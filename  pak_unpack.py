#!/usr/bin/env python3
# 和平精英 PAK 解包器 v13: 并行加速版
import glob, os, struct, sys, time, zlib
from concurrent.futures import ThreadPoolExecutor
from Crypto.Cipher import AES

KEY = b'\xAA' * 32
IV  = b'\xAA' * 16
UASSET_MAGIC = bytes.fromhex('c1832a9e')
ZHEAD = (0x01, 0x5e, 0x9c, 0xda)

def u32(b, o): return struct.unpack_from('<I', b, o)[0]
def u64(b, o): return struct.unpack_from('<Q', b, o)[0]

def aes_cbc(data):
    return AES.new(KEY, AES.MODE_CBC, IV).decrypt(data)

def clean_rel(name):
    name = name.replace('\\', '/')
    while name.startswith('../'):
        name = name[3:]
    while '/../' in name:
        i = name.find('/../')
        j = name.rfind('/', 0, i)
        name = (name[:j] if j != -1 else '') + name[i + 4:]
    return name.lstrip('/')

def parse_dir(buf):
    entries, pos = [], 0
    while pos < len(buf):
        z = buf.find(b'\x00', pos)
        if z == -1: break
        name = buf[pos:z]
        if not name: break
        is_dir = name.endswith(b'/')
        field = 8 if is_dir else 4
        p2 = z + 1 + field
        if p2 + 4 > len(buf): break
        nl = u32(buf, p2)
        pos2 = p2 + 4
        z2 = buf.find(b'\x00', pos2)
        if z2 != -1 and z2 - pos2 + 1 != nl: break
        entries.append((name.decode('utf-8', 'replace'), is_dir))
        pos = pos2
    return entries

def locate_dir(buf):
    anchors = [i for i in range(1, len(buf))
               if 32 <= buf[i] < 127 and not (32 <= buf[i - 1] < 127)]
    for pos in anchors:
        e = parse_dir(buf[pos:])
        if len(e) >= 50:
            return pos, e
    return None, []

def find_heads(data):
    heads, pos = [], 0
    while True:
        pos = data.find(b'\x78', pos)
        if pos == -1:
            break
        if pos + 1 < len(data) and data[pos + 1] in ZHEAD:
            heads.append(pos)
        pos += 1
    return heads

def try_head(args):
    data, h = args
    d = zlib.decompressobj()
    try:
        out = d.decompress(data[h:])
    except zlib.error:
        return None
    used = len(data[h:]) - len(d.unused_data)
    if used <= 0:
        return None
    return out, h, used

def collect_streams(data):
    heads = find_heads(data)
    with ThreadPoolExecutor(max_workers=16) as ex:
        results = list(ex.map(try_head, [(data, h) for h in heads]))
    valid = sorted((r for r in results if r is not None), key=lambda r: r[1])
    streams, end = [], 0
    for out, h, used in valid:
        if h >= end:
            streams.append((out, h, used))
            end = h + used
    return streams

def classify(out, name):
    low = name.lower()
    if low.endswith(('.uasset', '.umap')):
        return 1 if out[:4] == UASSET_MAGIC else 0
    if low.endswith(('.ini', '.txt', '.json', '.cfg')):
        txt = out[:1024]
        return 1 if sum(1 for c in txt if c in (9, 10, 13) or 32 <= c < 127) > len(txt) * 0.8 else 0
    return 0

def save_one(args):
    out, name, out_root = args
    dst = os.path.join(out_root, clean_rel(name))
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, 'wb') as w:
        w.write(out)
    return True

def unpack_patch(raw, fsize, out_root):
    d = zlib.decompressobj()
    d.decompress(raw[94:])
    rest = d.unused_data
    rest_start = fsize - len(rest)
    TW = min(fsize, 1048576)
    tailwin = raw[-TW:]
    rel, manifest = locate_dir(tailwin[:-52])
    if manifest is None:
        return False
    dir_abs = fsize - TW + rel
    files = [m[0] for m in manifest if not m[1]]
    dirs = [m[0] for m in manifest if m[1]]
    data = raw[rest_start + 103:dir_abs]

    t0 = time.time()
    ss = collect_streams(data)
    print(f"  流提取 {len(ss)} 个, {time.time()-t0:.2f}s")

    if len(ss) > len(files):
        best_k, best_s, best = 0, -1, ss[:len(files)]
        for k in range(0, min(96, len(ss) - len(files) + 1)):
            trial = ss[k:k + len(files)]
            s = sum(classify(o, n) for (o, _, _), n in zip(trial, files))
            if s > best_s:
                best_k, best_s, best = k, s, trial
        ss = best

    for dn in dirs:
        os.makedirs(os.path.join(out_root, clean_rel(dn)), exist_ok=True)

    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(save_one, [(out, name, out_root)
                               for (out, _, _), name in zip(ss, files)]))
    with open(os.path.join(out_root, 'manifest.txt'), 'w', encoding='utf-8') as w:
        for i, m in enumerate(manifest):
            w.write(f"{i}\t{m[0]}\n")
    print(f"[补丁包] 文件 {len(files)}, 目录 {len(dirs)}, 总用时 {time.time()-t0:.2f}s")
    return True

def parse_index(idx, fsize):
    def try_parse(padded):
        entries, pos, n = [], 0, len(idx)
        while pos + 28 <= n:
            off = u64(idx, pos); sz = u64(idx, pos + 8)
            unc = u64(idx, pos + 16); meth = u32(idx, pos + 24)
            pos += 28
            z = idx.find(b'\x00', pos)
            if z == -1: break
            name = idx[pos:z]
            pos = (z + 1 + 15) & ~15 if padded else z + 1
            if not name: continue
            if not (0 <= off < fsize and 0 <= sz <= fsize):
                break
            entries.append((name.decode('utf-8', 'replace'), off, sz, unc, meth))
        return entries
    a, b = try_parse(False), try_parse(True)
    return a if len(a) >= len(b) else b

def unpack_main(pak, fsize, out_root):
    with open(pak, 'rb') as f:
        f.seek(-4, 2)
        idx_len = struct.unpack('<I', f.read(4))[0]
        if idx_len > fsize or idx_len < 64:
            print(f"[主包] 索引长度异常 {idx_len}")
            return
        f.seek(fsize - idx_len)
        enc = f.read(idx_len)
        dec = aes_cbc(enc)
        real = u32(dec, len(dec) - 4)
        idx = dec[:real] if 32 <= real <= len(dec) - 4 else dec
        entries = parse_index(idx, fsize)
        print(f"[主包] 索引条目 {len(entries)}")
        ok = fail = 0
        t0 = time.time()
        for name, off, sz, unc, meth in entries:
            if sz == 0:
                os.makedirs(os.path.join(out_root, clean_rel(name)), exist_ok=True)
                continue
            try:
                enc_len = ((sz + 127) // 128) * 128
                f.seek(off)
                blob = aes_cbc(f.read(enc_len))
                data = blob[:sz]
                if meth == 0:
                    outb = data
                elif meth == 1:
                    try:
                        outb = zlib.decompress(data)
                    except zlib.error:
                        outb = data
                else:
                    outb = data
                dst = os.path.join(out_root, clean_rel(name))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with open(dst, 'wb') as w:
                    w.write(outb)
                ok += 1
            except Exception as e:
                fail += 1
                if fail <= 5:
                    print(f"  失败 {name}: {e}")
        print(f"[主包] 成功 {ok}, 失败 {fail}, 用时 {time.time()-t0:.1f}s")

def unpack(pak, out_root):
    fsize = os.path.getsize(pak)
    print(f"=== {pak} ({fsize/1048576:.1f} MB)")
    with open(pak, 'rb') as f:
        probe = f.read(262144)
    if probe[94:96] == b'\x78\x9c':
        with open(pak, 'rb') as f:
            raw = f.read()
        if unpack_patch(raw, fsize, out_root):
            return
    unpack_main(pak, fsize, out_root)

def main():
    pak_in = input('PAK 路径或目录: ').strip().strip("'\"")
    out_root = input('保存目录: ').strip().strip("'\"")
    pak_in = os.path.expanduser(pak_in)
    out_root = os.path.expanduser(out_root)
    os.makedirs(out_root, exist_ok=True)
    paks = sorted(glob.glob(os.path.join(pak_in, '*.pak'))) if os.path.isdir(pak_in) else [pak_in]
    with ThreadPoolExecutor(max_workers=2) as ex:
        list(ex.map(lambda p: unpack(p, out_root) if os.path.isfile(p) else None, paks))

if __name__ == '__main__':
    main()