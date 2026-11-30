#!/usr/bin/env python3
"""从 APK 中提取签名证书（DER），供 FinaSU 内核的"第二信任槽"使用。

FinaSU（LyraVoid/FinaSU）的内核在编译期把官方管理器的签名证书烧进
Kbuild 变量 KSU_EXPECTED_SIZE2 / KSU_EXPECTED_HASH2；内核启动后只信任
槽内签名的管理器，未注入时 root 会被上游 KernelSU 管理器抢占、FinaSU
管理器显示"未安装"。

内核侧校验逻辑（kernel/manager/apk_sign.c 的 check_block()）只解析
APK Signature Scheme **v2** 块（pair id 0x7109871a），取首个签名者的
首张证书，比较：

    certificate_size == key.size          (DER 字节长度)
    sha256(cert_der) == key.sha256        (小写十六进制)

所以本脚本输出的格式与之一致：每个唯一证书一行

    <0x%04x> <sha256hex>

用法：
    python3 extract_manager_cert.py <apk> [<apk> ...]

未找到任何证书时返回码为 1。
"""

import hashlib
import struct
import sys

V2_BLOCK_ID = 0x7109871A
V3_BLOCK_ID = 0xF05368C0
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


def iter_certs_from_signer_block(payload):
    """遍历某个 v2/v3 pair 负载中的所有签名者证书（DER）。"""
    if len(payload) < 4:
        return
    signers_end = 4 + u32(payload, 0)
    if signers_end > len(payload):
        return
    q = 4
    while q + 4 <= signers_end:
        signer_len = u32(payload, q)
        q += 4
        signer = payload[q:q + signer_len]
        q += signer_len
        if len(signer) < 4:
            continue
        sd_len = u32(signer, 0)
        sd = signer[4:4 + sd_len]
        if len(sd) < 4:
            continue
        # signed data: digests sequence, then certificates sequence
        digests_len = u32(sd, 0)
        r = 4 + digests_len
        if r + 4 > len(sd):
            continue
        certs_len = u32(sd, r)
        r += 4
        cert_section = sd[r:r + certs_len]
        c = 0
        while c + 4 <= len(cert_section):
            cert_len = u32(cert_section, c)
            c += 4
            if c + cert_len > len(cert_section):
                break
            yield cert_section[c:c + cert_len]
            c += cert_len


def extract_certs(data, want_ids):
    """按文件内顺序产出 (pair_id, DER) —— 只取 want_ids 里的签名块。"""
    magic_off = data.find(APK_SIG_BLOCK_MAGIC)
    if magic_off == -1 or magic_off < 8:
        return
    block_end = magic_off + len(APK_SIG_BLOCK_MAGIC)
    block_size = u64(data, magic_off - 8)
    block_start = block_end - block_size - 8
    if block_start < 0:
        return
    pairs = data[block_start + 8:block_end - 24]
    # pair 用 uint64 长度前缀；块内字段用 uint32
    off = 0
    while off + 12 <= len(pairs):
        pair_len = u64(pairs, off)
        off += 8
        if pair_len < 4 or off + pair_len > len(pairs):
            break
        pair_id = u32(pairs, off)
        payload = pairs[off + 4:off + pair_len]
        if pair_id in want_ids:
            for der in iter_certs_from_signer_block(payload):
                if der:
                    yield pair_id, der
        off += pair_len


def collect(path):
    with open(path, "rb") as f:
        data = f.read()

    # 内核只认 v2，因此 v2 优先；仅当完全没有 v2 时才退回 v3
    for ids in ((V2_BLOCK_ID,), (V3_BLOCK_ID,)):
        found = []
        seen = set()
        for _pid, der in extract_certs(data, ids):
            digest = hashlib.sha256(der).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            found.append(der)
        if found:
            return found
    return []


def main():
    if len(sys.argv) < 2:
        print("usage: extract_manager_cert.py <apk> [<apk> ...]", file=sys.stderr)
        return 2

    seen = set()
    emitted = 0
    for path in sys.argv[1:]:
        for der in collect(path):
            digest = hashlib.sha256(der).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            print("0x%04x %s" % (len(der), digest))
            emitted += 1

    return 0 if emitted else 1


if __name__ == "__main__":
    sys.exit(main())
