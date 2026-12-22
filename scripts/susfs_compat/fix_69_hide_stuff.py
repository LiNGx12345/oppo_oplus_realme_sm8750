#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""修正 69_hide_stuff.patch 在 SUSFS v2.4.0 内核树中的 hunk 错位。

背景
----
SUSFS v2.4.0 的 50 号补丁在 fs/proc/task_mmu.c 的 show_map_vma() 中新增了
SUSFS_OPEN_REDIRECT 分支，其中也包含一行：
    pgoff = ((loff_t)vma->vm_pgoff) << PAGE_SHIFT;
`69_hide_stuff.patch` 是较早写的，fuzz 匹配时会把它的主要代码块插到该分支的
`#ifdef __fold_filemap_fixup_entry` 块里（该宏在本树中不是宏，代码被预处理器
整段丢弃），结果：
  * 69 的 map 伪装逻辑不生效；
  * 编译器报 unused variable / label / function 三个警告；
  * 若未来树上 `__fold_filemap_fixup_entry` 变成宏，还会直接编译失败。

本脚本在 `patch < 69_hide_stuff.patch` 之后运行：
  1. 从 show_map_vma() 中删除错位插入的代码块；
  2. 把它插入到 `if (file) { ... }` 内正常路径的末尾
     （`CONFIG_KSU_SUSFS_SUS_KSTAT` 的 #endif 之后、`if (file)` 的右花括号之前）；
  3. 把 `dentry` 变量声明、`show_vma_header_prefix_fake()`、`bypass:` 标签补齐校验；
  4. 确保包含 <linux/string.h>（strstr 声明），再做幂等性校验。

用法: fix_69_hide_stuff.py <common_dir>
"""
from pathlib import Path
import re
import sys

# 与 other_patch/69_hide_stuff.patch 中 hunk 3 新增行逐字节一致
BLOCK_LINES = [
    "\t\tdentry = file->f_path.dentry;",
    "        if (dentry) {",
    "        \tconst char *path = (const char *)dentry->d_name.name; ",
    '            if (strstr(path, "lineage")) {',
    "\t\t\tstart = vma->vm_start;",
    "\t\t\tend = vma->vm_end;",
    "\t\t\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);",
    '\t\t\tname = "/system/framework/framework-res.apk";',
    "\t\t\tgoto done;",
    "            }",
    '\t\t\tif (strstr(path, "jit-zygote-cache")) { ',
    "\t\t\tstart = vma->vm_start;",
    "\t\t\tend = vma->vm_end;",
    "\t\t\tshow_vma_header_prefix_fake(m, start, end, flags, pgoff, dev, ino);",
    "\t\t\tgoto bypass;",
    "            }",
    "        }",
]
BLOCK = "\n".join(BLOCK_LINES) + "\n"

FUNC_RE = re.compile(
    r"static void\s*\nshow_map_vma\(struct seq_file \*m, struct vm_area_struct \*vma\)\s*\n\{"
)
ANCHOR = "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n\t}\n"
ANCHOR_NEW = "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n" + BLOCK + "\t}\n"


def die(msg: str) -> None:
    print(f"::error::[hide_stuff] {msg}", file=sys.stderr)
    raise SystemExit(1)


def main() -> None:
    if len(sys.argv) != 2:
        die("用法: fix_69_hide_stuff.py <common_dir>")
    common = Path(sys.argv[1])
    task_mmu = common / "fs/proc/task_mmu.c"
    base_c = common / "fs/proc/base.c"
    if not task_mmu.is_file():
        die(f"缺少 {task_mmu}")

    text = task_mmu.read_text(encoding="utf-8", errors="surrogateescape")
    # 统一用 LF 处理（Linux runner 上本来就是 LF；Windows 下也避免 CRLF 干扰匹配）
    text = text.replace("\r\n", "\n")

    # 69_hide_stuff 的其余 hunk（函数、变量声明、bypass 标签）必须已经由 patch 应用
    for token, desc in (
        ("static void show_vma_header_prefix_fake(struct seq_file *m,",
         "show_vma_header_prefix_fake() 定义"),
        ("\tstruct dentry *dentry;", "struct dentry *dentry 声明"),
        ("\tbypass:\n", "bypass: 标签"),
    ):
        if token not in text:
            die(f"69_hide_stuff.patch 未完整应用：缺少 {desc}")

    # 显式补充 strstr 声明依赖（部分分支未间接包含 linux/string.h）
    if "#include <linux/string.h>" not in text:
        needle = "#include <linux/seq_file.h>\n"
        if needle not in text:
            die("找不到 include 锚点 #include <linux/seq_file.h>，无法补充 linux/string.h")
        text = text.replace(needle, needle + "#include <linux/string.h>\n", 1)

    m = FUNC_RE.search(text)
    if not m:
        die("找不到 show_map_vma() 函数定义")
    start = m.start()
    nxt = text.find("\nstatic ", m.end())
    if nxt < 0:
        # 最后一个函数时退而求其次：找函数结尾的 "\n}\n"
        nxt = text.find("\n}\n", m.end())
        if nxt < 0:
            die("无法定位 show_map_vma() 函数结束位置")
        nxt += 2  # 保留 "\n}"
    func = text[start:nxt]

    cnt = func.count(BLOCK)
    if cnt > 1:
        die(f"show_map_vma() 中发现 {cnt} 份 69 代码块，无法判定正确位置")
    if cnt == 1:
        # 可能被 fuzz 匹配到 SUSFS_OPEN_REDIRECT 的 #ifdef __fold_filemap_fixup_entry 块中
        func = func.replace(BLOCK, "", 1)

    if func.count(ANCHOR) != 1:
        die(f"show_map_vma() 中 SUS_KSTAT #endif 锚点出现 {func.count(ANCHOR)} 次（期望 1 次），"
            "内核源码结构可能已变化")
    func = func.replace(ANCHOR, ANCHOR_NEW, 1)
    text = text[:start] + func + text[nxt:]

    # ---- 校验：代码块必须恰好一份，且位于正常路径而非 __fold_filemap_fixup_entry 条件块内 ----
    m = FUNC_RE.search(text)
    start = m.start()
    nxt = text.find("\nstatic ", m.end())
    if nxt < 0:
        nxt = text.find("\n}\n", m.end()) + 2
    func = text[start:nxt]
    if func.count(BLOCK) != 1:
        die("修正后 69 代码块数量不为 1")
    pos_block = func.find(BLOCK)
    hdr = "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    pos_hdr = func.find(hdr)
    if pos_hdr < 0 or not func.startswith(BLOCK, pos_hdr + len(hdr)):
        die("69 代码块未紧跟 SUS_KSTAT #endif 插入")
    # 检查它不在任何未闭合的 #ifdef __fold_filemap_fixup_entry 中
    last_if = func.rfind("#ifdef __fold_filemap_fixup_entry", 0, pos_block)
    if last_if >= 0:
        last_end = func.find("#endif", last_if)
        if last_end < 0 or last_end > pos_block:
            die("69 代码块仍位于 #ifdef __fold_filemap_fixup_entry 内")
    # 检查它位于 if (file) 块的右花括号之前（即仍在文件映射分支内）
    close = func.find("\t}\n", pos_block + len(BLOCK))
    if close < 0 or pos_block > close:
        die("69 代码块未位于 if (file) 分支内")

    task_mmu.write_text(text, encoding="utf-8", errors="surrogateescape", newline="\n")

    # base.c 的 hunk 由 patch 正常应用；这里只做校验，不改内容
    if base_c.is_file():
        bt = base_c.read_text(encoding="utf-8", errors="replace")
        if "framework-res.apk" not in bt or "lineage" not in bt:
            die("fs/proc/base.c 的 69_hide_stuff.patch hunk 未生效")
    print("[hide_stuff] 69_hide_stuff.patch 代码块已从错位处移至 show_map_vma() 正常文件映射路径")


if __name__ == "__main__":
    main()
