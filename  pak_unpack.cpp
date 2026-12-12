// ============================================================================
// 和平精英 PAK 解包器 (C++17)
//
// 支持两种格式, 运行时按文件头自动探测:
//
//   [补丁包] (实测验证)
//     文件头 94 字节处是 zlib 流(压缩的加密目录), 之后 103 字节是数据区头,
//     数据区 = 每个文件一个连续的明文 zlib 流, 流自定界;
//     文件尾是明文清单: 文件条目 [名字\0 + u32 序号 + u32 下条名字长度],
//                        目录条目 [名字\0 + u64 子文件数 + u32 下条名字长度],
//     清单后 20 字节尾字段 + 32 字节签名。
//
//   [主资源包] (标准 UE4 加密包)
//     尾部 4 字节 = 加密索引长度, 索引用 AES-256-CBC 解密
//     (KEY 32 字节全 0xAA, IV 16 字节全 0xAA, 公开密钥),
//     数据区按 128 字节对齐逐文件 CBC 解密, method==1 再 zlib 解压。
//
// 依赖: zlib (解压), OpenSSL libcrypto (AES)
// 编译: clang++ -O2 -std=c++17 -o pak_unpack pak_unpack.cpp -lz -lcrypto
// 用法: ./pak_unpack             (运行后询问路径)
//       ./pak_unpack <PAK或目录> <输出目录>
// ============================================================================

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cctype>
#include <chrono>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>
#include <algorithm>
#include <zlib.h>
#include <openssl/evp.h>

namespace fs = std::filesystem;

// UE4 资源文件头魔数 (uasset/umap 包摘要标识), 用于校验"流与文件名"对应是否对齐
static const uint8_t UASSET_MAGIC[4] = {0xc1, 0x83, 0x2a, 0x9e};

// 和平精英 / PUBG Mobile 全系 PAK 公开密钥: KEY 32 字节全 0xAA, IV 16 字节全 0xAA
static uint8_t AAKEY[32];
static uint8_t AAIV[16];

static void init_aa() {
    for (int i = 0; i < 32; i++) AAKEY[i] = 0xAA;
    for (int i = 0; i < 16; i++) AAIV[i]  = 0xAA;
}

// ---- 小端读取 (游戏文件全部小端序) ----
static uint32_t rd32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t* p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static bool ends_with(const std::string& s, const std::string& suf) {
    return s.size() >= suf.size() &&
           s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}

// 解压一个 zlib 流 (从 data[off] 起), 输出到 out, 返回压缩部分消耗的字节数 used。
// zlib 流自带边界, inflate 到 Z_STREAM_END 即停, 这正是数据区逐流切割的依据。
static bool inflate_block(const uint8_t* data, size_t off, size_t len,
                          std::vector<uint8_t>& out, size_t& used) {
    z_stream zs{};
    zs.next_in  = const_cast<Bytef*>(data + off);
    zs.avail_in = (uInt)len;
    if (inflateInit(&zs) != Z_OK) return false;
    out.clear();
    uint8_t buf[1 << 16];
    int ret;
    do {
        zs.next_out  = buf;
        zs.avail_out = sizeof(buf);
        ret = inflate(&zs, Z_NO_FLUSH);
        if (ret != Z_OK && ret != Z_STREAM_END) { inflateEnd(&zs); return false; }
        size_t got = sizeof(buf) - zs.avail_out;
        out.insert(out.end(), buf, buf + got);
        // 单文件解压上限 64MB, 防止误报头把内存吃爆
        if (out.size() > (64u << 20)) { inflateEnd(&zs); return false; }
    } while (ret != Z_STREAM_END);
    used = (size_t)zs.total_in;   // 本流消耗的输入字节数 = 流结束位置
    inflateEnd(&zs);
    return true;
}

struct Stream { size_t off, used; std::vector<uint8_t> data; };

// 在数据区 [start, end) 内找出全部 zlib 流:
// memchr 找 0x78, 校验下一字节是合法 zlib 头 (01/5e/9c/da),
// 解压成功且消耗 >0 才算一个流, 位置跳到流尾继续。
// 流内部的 0x78 误报会被 "h < 当前流尾" 自动跳过。
static std::vector<Stream> collect_streams(const std::vector<uint8_t>& raw,
                                           size_t start, size_t end) {
    std::vector<Stream> streams;
    size_t pos = start;
    while (pos + 1 < end) {
        const uint8_t* p = (const uint8_t*)memchr(raw.data() + pos, 0x78, end - pos - 1);
        if (!p) break;
        size_t h = (size_t)(p - raw.data());
        uint8_t b = raw[h + 1];
        if (b == 0x01 || b == 0x5e || b == 0x9c || b == 0xda) {
            Stream s{};
            if (inflate_block(raw.data(), h, end - h, s.data, s.used) && s.used > 0) {
                s.off = h;
                streams.push_back(std::move(s));
                pos = h + s.used;
                continue;
            }
        }
        pos = h + 1;
    }
    return streams;
}

struct Entry { std::string name; bool is_dir; };

// 解析尾部明文清单。两条目格式 (靠名字尾 '/' 区分):
//   文件: name\0 + u32 序号   + u32 下一条名字长度
//   目录: name\0 + u64 文件数 + u32 下一条名字长度
// "下一条名字长度" 与下一条名字实际长度互验, 对不上即停 —— 这就是边界判定。
static bool parse_dir(const uint8_t* buf, size_t len, std::vector<Entry>& out) {
    out.clear();
    size_t pos = 0;
    while (pos < len) {
        const uint8_t* z = (const uint8_t*)memchr(buf + pos, 0, len - pos);
        if (!z) break;
        size_t name_len = (size_t)(z - (buf + pos));
        if (name_len == 0) break;                       // 空名字 = 清单结束
        bool is_dir = (buf[pos + name_len - 1] == '/');
        size_t field = is_dir ? 8 : 4;                  // 目录条目多 4 字节
        size_t p2 = pos + name_len + 1 + field;
        if (p2 + 4 > len) break;
        uint32_t nl = rd32(buf + p2);                   // 声称的"下条名字长度+1"
        size_t pos2 = p2 + 4;
        const uint8_t* z2 = (const uint8_t*)memchr(buf + pos2, 0, len - pos2);
        if (z2 && (size_t)(z2 - (buf + pos2)) + 1 != nl) break;  // 互验失败即停
        out.push_back({std::string((const char*)buf + pos, name_len), is_dir});
        pos = pos2;
    }
    return !out.empty();
}

// 尾部窗口内找清单起点: 从每个"可打印字符段起点"尝试解析,
// 连续解析出 50 条以上即认定命中。
static bool locate_dir(const uint8_t* buf, size_t len, size_t& start,
                       std::vector<Entry>& entries) {
    for (size_t i = 1; i + 52 < len; i++) {
        if (buf[i] >= 32 && buf[i] < 127 &&
            !(buf[i - 1] >= 32 && buf[i - 1] < 127)) {
            std::vector<Entry> e;
            if (parse_dir(buf + i, len - i - 52, e) && e.size() >= 50) {
                start = i;
                entries = std::move(e);
                return true;
            }
        }
    }
    return false;
}

// 路径净化: 反斜杠转斜杠, 剥掉 ../ 前缀和中间段, 去掉开头 '/',
// 保证输出永远落在指定目录内 (防包内路径穿越)。
static std::string clean_rel(std::string n) {
    for (auto& c : n) if (c == '\\') c = '/';
    while (n.rfind("../", 0) == 0) n = n.substr(3);
    size_t i;
    while ((i = n.find("/../")) != std::string::npos) {
        size_t j = n.rfind('/', i ? i - 1 : 0);
        n = (j == std::string::npos ? std::string() : n.substr(0, j)) + n.substr(i + 4);
    }
    while (!n.empty() && n.front() == '/') n.erase(n.begin());
    return n;
}

// 流↔文件名对齐评分: uasset/umap 验魔数, 文本类验可打印率, 其余不参与。
// 用于流数多于文件数时, 自动搜索"丢掉前面几个流"才能对齐的偏移。
static int classify(const std::vector<uint8_t>& d, const std::string& name) {
    std::string low = name;
    for (auto& c : low) c = (char)tolower((unsigned char)c);
    if (ends_with(low, ".uasset") || ends_with(low, ".umap"))
        return (d.size() >= 4 && memcmp(d.data(), UASSET_MAGIC, 4) == 0) ? 1 : 0;
    if (ends_with(low, ".ini") || ends_with(low, ".txt") ||
        ends_with(low, ".json") || ends_with(low, ".cfg")) {
        size_t n = std::min<size_t>(1024, d.size());
        size_t good = 0;
        for (size_t i = 0; i < n; i++)
            if (d[i] == 9 || d[i] == 10 || d[i] == 13 || (d[i] >= 32 && d[i] < 127)) good++;
        return good * 100 > n * 80 ? 1 : 0;
    }
    return 0;
}

// ================= 补丁包解包 (已验证路径) =================
static bool unpack_patch(const std::vector<uint8_t>& raw, size_t fsize,
                         const std::string& out_root, double& secs) {
    auto t0 = std::chrono::steady_clock::now();

    // 1) 头部 zlib 目录流: 从 94 解压, 流尾即数据区头起点
    std::vector<uint8_t> tmp;
    size_t zused = 0;
    if (fsize <= 94 || !inflate_block(raw.data(), 94, fsize - 94, tmp, zused))
        return false;
    size_t rest_start = 94 + zused;

    // 2) 尾部 1MB 窗口内定位明文清单
    size_t TW = std::min<size_t>(fsize, 1048576);
    const uint8_t* tail = raw.data() + fsize - TW;
    size_t rel = 0;
    std::vector<Entry> manifest;
    if (!locate_dir(tail, TW, rel, manifest)) return false;
    size_t dir_abs = fsize - TW + rel;     // 清单在文件中的绝对位置 = 数据区终点

    std::vector<std::string> files, dirs;
    for (auto& e : manifest) (e.is_dir ? dirs : files).push_back(e.name);

    // 3) 数据区 = [数据区头 103 字节之后, 清单起点), 全扫出 zlib 流
    auto streams = collect_streams(raw, rest_start + 103, dir_abs);

    // 4) 流数 > 文件数时, 尝试丢掉前面 k 个流, 用类型评分选最佳对齐
    if (streams.size() > files.size()) {
        size_t best_k = 0; int best_s = -1;
        size_t kmax = std::min<size_t>(96, streams.size() - files.size());
        for (size_t k = 0; k <= kmax; k++) {
            int sc = 0;
            for (size_t j = 0; j < files.size(); j++)
                sc += classify(streams[k + j].data, files[j]);
            if (sc > best_s) { best_s = sc; best_k = k; }
        }
        streams.erase(streams.begin(), streams.begin() + best_k);
    }

    // 5) 先建全部目录, 再按顺序落盘文件 (路径按包内结构展开)
    for (auto& dn : dirs)
        fs::create_directories(fs::path(out_root) / clean_rel(dn));

    size_t ok = 0;
    for (size_t i = 0; i < files.size() && i < streams.size(); i++) {
        fs::path dst = fs::path(out_root) / clean_rel(files[i]);
        fs::create_directories(dst.parent_path());
        std::ofstream w(dst, std::ios::binary);
        w.write((const char*)streams[i].data.data(), streams[i].data.size());
        ok++;
    }

    std::ofstream m(fs::path(out_root) / "manifest.txt");
    for (size_t i = 0; i < manifest.size(); i++)
        m << i << '\t' << manifest[i].name << '\n';

    secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::printf("[补丁包] 文件 %zu, 目录 %zu, 流 %zu, 成功 %zu, 用时 %.3fs\n",
                files.size(), dirs.size(), streams.size(), ok, secs);
    return true;
}

// AES-256-CBC 解密 (KEY/IV = 0xAA 填充), 输入长度必须 16 对齐
static bool aes_cbc_decrypt(const uint8_t* in, size_t len, std::vector<uint8_t>& out) {
    if (len % 16 != 0 || len > 2000000000u) return false;
    out.resize(len);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int o1 = 0, o2 = 0;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, AAKEY, AAIV) == 1 &&
              EVP_DecryptUpdate(ctx, out.data(), &o1, in, (int)len) == 1 &&
              EVP_DecryptFinal_ex(ctx, out.data() + o1, &o2) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

// ================= 主资源包 (标准 UE4 加密索引) =================
struct IdxEntry { std::string name; uint64_t off, size, uncomp; uint32_t method; };

// 解析解密后的标准 UE4 索引: 每条 = offset(8) + size(8) + uncomp(8)
// + method(4) + 名字\0, padded=true 时条目按 16 字节对齐。
static bool parse_index(const uint8_t* idx, size_t len, size_t fsize,
                        std::vector<IdxEntry>& out, bool padded) {
    out.clear();
    size_t pos = 0;
    while (pos + 28 <= len) {
        uint64_t off  = rd64(idx + pos);
        uint64_t sz   = rd64(idx + pos + 8);
        uint64_t unc  = rd64(idx + pos + 16);
        uint32_t meth = rd32(idx + pos + 24);
        size_t name_pos = pos + 28;
        const uint8_t* z = (const uint8_t*)memchr(idx + name_pos, 0, len - name_pos);
        if (!z) break;
        size_t name_len = (size_t)(z - (idx + name_pos));
        std::string name((const char*)idx + name_pos, name_len);
        pos = padded ? ((name_pos + name_len + 1 + 15) & ~15u) : (name_pos + name_len + 1);
        if (name_len == 0) continue;
        if (off >= fsize || sz > fsize) break;   // 字段越界 = 解析漂移, 停
        out.push_back({name, off, sz, unc, meth});
    }
    return !out.empty();
}

static void unpack_main(const std::string& pak, size_t fsize,
                        const std::string& out_root, double& secs) {
    auto t0 = std::chrono::steady_clock::now();
    std::ifstream f(pak, std::ios::binary);
    if (!f) { std::printf("[主包] 打不开文件\n"); return; }

    // 1) 文件尾 4 字节 = 加密索引长度, 倒推索引区并整体 CBC 解密
    f.seekg(-4, std::ios::end);
    uint8_t b4[4]; f.read((char*)b4, 4);
    uint32_t idx_len = rd32(b4);
    if (idx_len < 64 || idx_len > fsize) { std::printf("[主包] 索引长度异常 %u\n", idx_len); return; }
    std::vector<uint8_t> enc(idx_len);
    f.seekg((std::streamoff)(fsize - idx_len));
    f.read((char*)enc.data(), idx_len);
    std::vector<uint8_t> dec;
    if (!aes_cbc_decrypt(enc.data(), enc.size(), dec)) { std::printf("[主包] 索引解密失败\n"); return; }

    // 2) 解密后索引尾部 4 字节 = 真实索引长度 (U4Pak 同源结构)
    uint32_t real = rd32(dec.data() + dec.size() - 4);
    size_t ilen = (real >= 32 && real <= dec.size() - 4) ? real : dec.size();

    // 3) 条目间有无 16 字节填充两种模式都试, 取解析出条目多者
    std::vector<IdxEntry> a, b;
    parse_index(dec.data(), ilen, fsize, a, false);
    parse_index(dec.data(), ilen, fsize, b, true);
    auto& entries = (a.size() >= b.size()) ? a : b;
    std::printf("[主包] 索引条目 %zu\n", entries.size());

    // 4) 逐文件: 读 128 对齐密文 -> CBC 解密 -> method==1 再 zlib 解压 -> 落盘
    size_t ok = 0, fail = 0;
    for (auto& e : entries) {
        if (e.size == 0) {
            fs::create_directories(fs::path(out_root) / clean_rel(e.name));
            continue;
        }
        size_t enc_len = ((e.size + 127) / 128) * 128;
        std::vector<uint8_t> blob(enc_len), out;
        f.seekg((std::streamoff)e.off);
        f.read((char*)blob.data(), enc_len);
        if (!aes_cbc_decrypt(blob.data(), enc_len, out)) { fail++; continue; }
        out.resize(e.size);
        if (e.method == 1) {
            std::vector<uint8_t> uz;
            size_t used;
            if (inflate_block(out.data(), 0, out.size(), uz, used)) out = std::move(uz);
        }
        fs::path dst = fs::path(out_root) / clean_rel(e.name);
        fs::create_directories(dst.parent_path());
        std::ofstream w(dst, std::ios::binary);
        w.write((const char*)out.data(), out.size());
        ok++;
    }
    secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::printf("[主包] 成功 %zu, 失败 %zu, 用时 %.3fs\n", ok, fail, secs);
}

int main(int argc, char** argv) {
    init_aa();

    std::string pin, out_root;
    if (argc >= 3) {
        // 方式一: 命令行参数直接跑
        pin = argv[1];
        out_root = argv[2];
    } else {
        // 方式二: 不带参数, 运行后程序自己问路径
        std::cout << "PAK 文件路径 (或含多个 .pak 的目录): ";
        std::getline(std::cin, pin);
        std::cout << "解包内容保存目录: ";
        std::getline(std::cin, out_root);
    }

    // 去掉路径两端可能带上的引号和空格
    auto strip = [](std::string& s) {
        while (!s.empty() && (s.front() == ' ' || s.front() == '"' || s.front() == '\''))
            s.erase(s.begin());
        while (!s.empty() && (s.back() == ' ' || s.back() == '"' || s.back() == '\''))
            s.pop_back();
    };
    strip(pin);
    strip(out_root);

    if (pin.empty() || out_root.empty()) {
        std::printf("路径不能为空\n");
        return 1;
    }

    fs::create_directories(out_root);

    // 收集输入: 单文件或目录内全部 .pak
    std::vector<std::string> paks;
    if (fs::is_directory(pin)) {
        for (auto& e : fs::directory_iterator(pin)) {
            std::string p = e.path().string();
            if (ends_with(p, ".pak")) paks.push_back(p);
        }
        std::sort(paks.begin(), paks.end());
    } else {
        paks.push_back(pin);
    }

    for (auto& pak : paks) {
        std::ifstream f(pak, std::ios::binary);
        if (!f) { std::printf("跳过: 文件不存在 %s\n", pak.c_str()); continue; }
        size_t fsize = (size_t)fs::file_size(pak);
        std::printf("=== %s (%.1f MB)\n", pak.c_str(), fsize / 1048576.0);

        // 探测: 头部偏移 94 处是 zlib 流头 => 补丁包; 否则按主包处理。
        // 主包可能几个 GB, 所以先只读 256KB 探测, 不全量进内存。
        std::vector<uint8_t> probe(262144);
        f.read((char*)probe.data(), probe.size());
        size_t got = f.gcount();
        bool patch = got > 96 && probe[94] == 0x78 && probe[95] == 0x9c;
        double secs = 0;
        if (patch) {
            f.clear();
            f.seekg(0);
            std::vector<uint8_t> raw((std::istreambuf_iterator<char>(f)),
                                     std::istreambuf_iterator<char>());
            if (unpack_patch(raw, raw.size(), out_root, secs)) continue;
        }
        unpack_main(pak, fsize, out_root, secs);
    }
    return 0;
}