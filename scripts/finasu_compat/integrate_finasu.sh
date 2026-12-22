#!/usr/bin/env bash
# ============================================================================
# FinaSU 内核树内集成（内置驱动 + 官方管理器签名证书注入）
#
# 用法:
#   integrate_finasu.sh <kernel_workspace> <common_dir> <enable_susfs y|n> [finasu_ref]
#
# 参数:
#   kernel_workspace  OKI 工作目录（内部会创建/使用 KernelSU 子目录）
#   common_dir        内核 common 目录（包含 drivers/、arch/、Makefile 等）
#   enable_susfs      y：启用 SUSFS（使用 FinaSU 的 SUSFS Inline 后端）
#                     n：不启用 SUSFS（使用 Tracepoint 后端）
#   finasu_ref        FinaSU 分支/标签/提交；留空默认 master
#
# 可选环境变量:
#   FINASU_REPO           FinaSU 仓库地址，默认 https://github.com/LyraVoid/FinaSU.git
#   FINASU_SRC            使用已存在的本地 FinaSU 源码目录（不再 clone）
#   FINASU_MANAGER_APK    本地 FinaSU 管理器 APK（用于提取签名证书）
#   FINASU_CERT_SIZE      内核第二信任槽证书 DER 大小（如 0x033b）
#   FINASU_CERT_HASH      内核第二信任槽证书 SHA-256（64 位十六进制）
#   FINASU_SKIP_NETWORK   设为 1 时禁止联网下载 Release APK（需自备证书或 APK）
#
# 说明:
#   1. FinaSU 官方管理器签名与上游 KernelSU 默认槽不同，必须把官方管理器证书
#      写入 Kbuild 的 EXPECTED_SIZE2/EXPECTED_HASH2（第二信任槽），否则 FinaSU
#      管理器无法识别内核。
#   2. 启用 SUSFS 时，内核侧 50 号补丁必须带有 FinaSU 的 ksu_handle_* 直调入口
#      （SUSFS Inline）。调用方在内核补丁应用后应运行
#      kernel/tools/check_susfs_inline.sh 校验，失败时回退 Tracepoint。
#   3. 本脚本幂等：重复执行不会重复追加 Makefile/Kconfig/defconfig 条目。
# ============================================================================
set -euo pipefail

usage() {
  echo "用法: $0 <kernel_workspace> <common_dir> <enable_susfs y|n> [finasu_ref]" >&2
}

KW_RAW="${1:-}"
COMMON_RAW="${2:-}"
ENABLE_SUSFS="${3:-n}"
REQUESTED_REF="${4:-${FINASU_REF:-}}"

# 兼容 workflow_dispatch 布尔输入（"true"/"false"）与本地脚本的 y/n 约定
case "${ENABLE_SUSFS,,}" in
  y|yes|true|1|on) SUSFS_ENABLED=1 ;;
  *)               SUSFS_ENABLED=0 ;;
esac

[ -n "$KW_RAW" ] && [ -n "$COMMON_RAW" ] || { usage; exit 2; }
[ -d "$KW_RAW" ] || { echo "::error::[FinaSU] kernel_workspace 不存在: $KW_RAW" >&2; exit 1; }
[ -d "$COMMON_RAW" ] || { echo "::error::[FinaSU] common 目录不存在: $COMMON_RAW" >&2; exit 1; }

KW="$(cd "$KW_RAW" && pwd)"
COMMON="$(cd "$COMMON_RAW" && pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_EXTRACTOR="$SCRIPT_DIR/extract_manager_cert.py"

PY="${PYTHON:-python3}"
"$PY" -c '' >/dev/null 2>&1 || PY=python
"$PY" -c '' >/dev/null 2>&1 || { echo "::error::[FinaSU] 找不到可用的 python3/python" >&2; exit 1; }

log() { echo "[FinaSU] $*"; }
die() { echo "::error::[FinaSU] $*" >&2; exit 1; }

KSU_DIR="$KW/KernelSU"
DRIVERS="$COMMON/drivers"
DEFCONFIG="$COMMON/arch/arm64/configs/gki_defconfig"
KSU_REPO="${FINASU_REPO:-https://github.com/LyraVoid/FinaSU.git}"

[ -d "$DRIVERS" ] || die "drivers 目录不存在: $DRIVERS"
[ -f "$DEFCONFIG" ] || die "defconfig 不存在: $DEFCONFIG"
[ -f "$CERT_EXTRACTOR" ] || die "缺少管理器证书提取脚本: $CERT_EXTRACTOR"

# ---------------------------------------------------------------------------
# 1. 获取 FinaSU 源码
# ---------------------------------------------------------------------------
USED_LOCAL_SRC=0
if [ -n "${FINASU_SRC:-}" ]; then
  [ -d "$FINASU_SRC/kernel" ] || die "FINASU_SRC 不是有效的 FinaSU 源码目录: $FINASU_SRC"
  SRC_ABS="$(cd "$FINASU_SRC" && pwd)"
  USED_LOCAL_SRC=1
  if [ "$SRC_ABS" != "$KSU_DIR" ]; then
    rm -rf "$KSU_DIR"
    cp -a "$SRC_ABS" "$KSU_DIR"
    log "使用本地 FinaSU 源码: $SRC_ABS"
  fi
elif [ ! -d "$KSU_DIR/kernel" ]; then
  log "克隆 FinaSU: $KSU_REPO"
  git clone "$KSU_REPO" "$KSU_DIR" || die "克隆 FinaSU 失败"
fi

[ -d "$KSU_DIR/kernel" ] || die "FinaSU kernel 目录不存在: $KSU_DIR/kernel"

if [ -d "$KSU_DIR/.git" ]; then
  if [ -n "$REQUESTED_REF" ]; then
    if ! git -C "$KSU_DIR" checkout -q "$REQUESTED_REF" 2>/dev/null; then
      git -C "$KSU_DIR" fetch -q origin "$REQUESTED_REF" --tags 2>/dev/null || \
        git -C "$KSU_DIR" fetch -q origin "$REQUESTED_REF" 2>/dev/null || true
      git -C "$KSU_DIR" checkout -q "$REQUESTED_REF" 2>/dev/null || \
        git -C "$KSU_DIR" checkout -q FETCH_HEAD 2>/dev/null || die "无法检出 FinaSU 引用: $REQUESTED_REF"
    fi
    log "已检出 FinaSU 引用: $REQUESTED_REF"
  elif [ "$USED_LOCAL_SRC" = "0" ]; then
    # 网络全新克隆：默认使用 master 分支（与上游管理器发布通道一致）
    if ! git -C "$KSU_DIR" checkout -q master 2>/dev/null; then
      git -C "$KSU_DIR" checkout -q dev 2>/dev/null || true
    fi
  fi
else
  log "警告: FinaSU 源码无 .git（zip 快照？），KSU_VERSION 将回退为上游默认值；联网构建请直接 clone"
fi

# GitHub zip 快照会把原先的符号链接解成普通文本文件；这里修复内核编译依赖的两处链接。
if [ -f "$KSU_DIR/kernel/include/uapi" ] && [ ! -L "$KSU_DIR/kernel/include/uapi" ] && \
   [ "$(cat "$KSU_DIR/kernel/include/uapi" 2>/dev/null)" = "../../uapi" ]; then
  rm -f "$KSU_DIR/kernel/include/uapi"
  ln -s ../../uapi "$KSU_DIR/kernel/include/uapi"
  log "已修复 kernel/include/uapi 符号链接（zip 快照）"
fi
if [ -f "$KSU_DIR/kernel/uapi" ] && [ ! -L "$KSU_DIR/kernel/uapi" ] && \
   [ "$(cat "$KSU_DIR/kernel/uapi" 2>/dev/null)" = "../uapi" ]; then
  rm -f "$KSU_DIR/kernel/uapi"
fi
if [ -d "$KSU_DIR/uapi" ] && [ ! -e "$KSU_DIR/kernel/uapi" ]; then
  ln -s ../uapi "$KSU_DIR/kernel/uapi"
  log "已链接 KernelSU/uapi -> KernelSU/kernel/uapi"
fi
[ -e "$KSU_DIR/kernel/uapi/supercall.h" ] || die "FinaSU UAPI 头文件不可用: $KSU_DIR/kernel/uapi/supercall.h"

# ---------------------------------------------------------------------------
# 2. 检查 Hook 后端支持
# ---------------------------------------------------------------------------
if [ "$SUSFS_ENABLED" = "1" ]; then
  grep -qE '^[[:space:]]*config KSU_HOOK_SUSFS_INLINE' "$KSU_DIR/kernel/Kconfig" || \
    die "当前 FinaSU 提交不支持 SUSFS Inline（Kconfig 无 KSU_HOOK_SUSFS_INLINE）；请更新 FinaSU 或关闭 SUSFS"
  [ -f "$KSU_DIR/kernel/tools/check_susfs_inline.sh" ] || \
    die "当前 FinaSU 提交缺少 kernel/tools/check_susfs_inline.sh；请更新 FinaSU 或关闭 SUSFS"
  HOOK_CONFIG="CONFIG_KSU_HOOK_SUSFS_INLINE=y"
  log "SUSFS 已启用：FinaSU 使用 SUSFS Inline 直调后端（补丁后需通过 check_susfs_inline.sh 校验）"
else
  HOOK_CONFIG="CONFIG_KSU_HOOK_TRACEPOINT=y"
  log "SUSFS 未启用：FinaSU 使用 Tracepoint 后端"
fi

# ---------------------------------------------------------------------------
# 3. 接入内核树（drivers/kernelsu 符号链接、Makefile、Kconfig、头文件镜像）
# ---------------------------------------------------------------------------
KERNEL_REAL="$(cd "$KSU_DIR/kernel" && pwd -P)"
REL_KERNEL="$(cd "$DRIVERS" && "$PY" -c 'import os,sys; print(os.path.relpath(os.path.abspath(sys.argv[1]), os.getcwd()))' "$KERNEL_REAL")"
ln -sfn "$REL_KERNEL" "$DRIVERS/kernelsu"
log "drivers/kernelsu -> $REL_KERNEL"

if ! grep -q "obj-.*CONFIG_KSU.*kernelsu/" "$DRIVERS/Makefile"; then
  # 先补空行：部分 vendor 树的 Makefile 末行没有换行符
  printf '\nobj-$(CONFIG_KSU) += kernelsu/\n' >> "$DRIVERS/Makefile"
  log "已向 drivers/Makefile 添加 kernelsu 目标"
fi
if ! grep -q 'source "drivers/kernelsu/Kconfig"' "$DRIVERS/Kconfig"; then
  sed -i '/endmenu/i source "drivers/kernelsu/Kconfig"' "$DRIVERS/Kconfig"
  log "已向 drivers/Kconfig 注册 kernelsu/Kconfig"
fi
grep -q 'source "drivers/kernelsu/Kconfig"' "$DRIVERS/Kconfig" || die "drivers/Kconfig 注册 kernelsu 失败"

# FinaSU 部分源码以 "klog.h" / "uapi/xxx.h" 形式包含头文件，在 kernel 根目录补同名软链，
# 使 -I$(KSU_KERNEL_DIR) 与 -I$(KSU_KERNEL_DIR)/include 两种形式都能解析。
for h in "$KSU_DIR"/kernel/include/*.h; do
  [ -e "$h" ] || continue
  hb="$(basename "$h")"
  if [ ! -e "$KSU_DIR/kernel/$hb" ]; then
    ln -s "include/$hb" "$KSU_DIR/kernel/$hb"
  fi
done

# ---------------------------------------------------------------------------
# 4. Kbuild 兼容修复
# ---------------------------------------------------------------------------
KBUILD="$KSU_DIR/kernel/Kbuild"
[ -f "$KBUILD" ] || die "缺少 $KBUILD"

"$PY" - "$KBUILD" <<'PY'
from pathlib import Path
import sys

p = Path(sys.argv[1])
s = p.read_text(encoding="utf-8")
old = "KSU_KERNEL_DIR := $(srctree)/$(src)"
new = "KSU_KERNEL_DIR := $(if $(wildcard $(srctree)/$(src)/preinit/runner/runner.c),$(srctree)/$(src),$(src))"
if old in s:
    s = s.replace(old, new, 1)
    p.write_text(s, encoding="utf-8", newline="\n")
    print("[FinaSU] compat: KSU_KERNEL_DIR 已改为 wildcard 自校验拼接（适配 O=out 相对 $(src)）")
elif new not in s:
    print("[FinaSU] compat: Kbuild 未找到 KSU_KERNEL_DIR 赋值，跳过（上游结构可能已变化）")
PY

# ---------------------------------------------------------------------------
# 5. 管理器签名证书 -> 内核第二信任槽
# ---------------------------------------------------------------------------
CERT_SIZE="${FINASU_CERT_SIZE:-}"
CERT_HASH="${FINASU_CERT_HASH:-}"
TMP_DIR=""
cleanup() { if [ -n "$TMP_DIR" ]; then rm -rf "$TMP_DIR"; fi; }
trap cleanup EXIT

if [ -z "$CERT_SIZE" ] || [ -z "$CERT_HASH" ]; then
  APK="${FINASU_MANAGER_APK:-}"
  if [ -z "$APK" ] || [ ! -f "$APK" ]; then
    if [ "${FINASU_SKIP_NETWORK:-0}" = "1" ]; then
      die "未提供 FINASU_CERT_SIZE/FINASU_CERT_HASH 或 FINASU_MANAGER_APK，且 FINASU_SKIP_NETWORK=1"
    fi
    log "未提供管理器证书，尝试从 FinaSU 最新 Release APK 提取..."
    TMP_DIR="$(mktemp -d)"
    REL_JSON="$TMP_DIR/release.json"
    CURL_ARGS=(-sL --fail --retry 3 --retry-delay 3 --max-time 60)
    if [ -n "${GITHUB_TOKEN:-}" ]; then
      CURL_ARGS+=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
    fi
    APK_URL=""
    # 优先走 GitHub API（工作流传入 GITHUB_TOKEN 可避免匿名 60 次/小时限流）
    if curl "${CURL_ARGS[@]}" -o "$REL_JSON" "https://api.github.com/repos/LyraVoid/FinaSU/releases/latest" 2>/dev/null; then
      APK_URL="$("$PY" - "$REL_JSON" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        d = json.load(f)
except Exception:
    sys.exit(0)
for a in d.get("assets", []) if isinstance(d, dict) else []:
    if str(a.get("name", "")).endswith(".apk"):
        print(a.get("browser_download_url", ""))
        break
PY
)"
    fi
    # API 不可用（限流/网络）时回退到 Release 页面解析，不依赖 API 配额
    if [ -z "$APK_URL" ]; then
      log "GitHub API 未返回 APK 资产（可能触发限流），回退到 Release 页面解析..."
      TAG_URL="$(curl -sIL -o /dev/null -w '%{url_effective}' --max-time 60 https://github.com/LyraVoid/FinaSU/releases/latest || true)"
      TAG="${TAG_URL##*/}"
      APK_PATH=""
      if [ -n "$TAG" ] && [ "$TAG" != "latest" ]; then
        APK_PATH="$(curl -sL --max-time 60 "https://github.com/LyraVoid/FinaSU/releases/expanded_assets/$TAG" \
          | grep -oE 'href="[^"]+\.apk"' | head -n1 | sed -e 's/^href="//' -e 's/"$//' || true)"
      fi
      if [ -n "$APK_PATH" ]; then
        case "$APK_PATH" in
          http*) APK_URL="$APK_PATH" ;;
          *) APK_URL="https://github.com${APK_PATH}" ;;
        esac
      fi
    fi
    [ -n "$APK_URL" ] || die "无法获取 FinaSU 最新 Release 的 APK 资产（可手动设置 FINASU_CERT_SIZE/FINASU_CERT_HASH 或 FINASU_MANAGER_APK）"
    APK="$TMP_DIR/manager.apk"
    curl -sL --fail --retry 3 --max-time 300 -o "$APK" "$APK_URL" || die "下载 FinaSU Release APK 失败"
  fi
  CERT_INFO="$("$PY" "$CERT_EXTRACTOR" "$APK" 2>/dev/null | head -n1 || true)"
  [ -n "$CERT_INFO" ] || die "无法从管理器 APK 提取 v2/v3 签名证书: $APK"
  [ -z "$CERT_SIZE" ] && CERT_SIZE="$(printf '%s\n' "$CERT_INFO" | awk '{print $1}')"
  [ -z "$CERT_HASH" ] && CERT_HASH="$(printf '%s\n' "$CERT_INFO" | awk '{print $2}')"
fi

[ -n "$CERT_SIZE" ] && [ -n "$CERT_HASH" ] || die "管理器证书不完整（需要同时提供 size 与 sha256）"
[[ "$CERT_SIZE" =~ ^0x[0-9a-fA-F]+$ ]] || die "证书 size 格式非法: $CERT_SIZE（应形如 0x033b）"
[[ "$CERT_HASH" =~ ^[0-9a-fA-F]{64}$ ]] || die "证书 hash 格式非法（应为 64 位十六进制 sha256）"
CERT_HASH="$(printf '%s' "$CERT_HASH" | tr 'A-F' 'a-f')"

log "注入管理器签名证书到第二信任槽: size=$CERT_SIZE sha256=$CERT_HASH"
"$PY" - "$KBUILD" "$CERT_SIZE" "$CERT_HASH" <<'PY'
from pathlib import Path
import re
import sys

p = Path(sys.argv[1])
size, h = sys.argv[2], sys.argv[3]
lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
# 幂等：先移除旧的注入行
drop = re.compile(r'^KSU_(?:EXPECTED_SIZE2|EXPECTED_HASH2|SECOND_SIGNATURE_RELEASE)\s*:=')
lines = [l for l in lines if not drop.match(l) and "injected by oppo_oplus_realme_sm8750" not in l]
out = []
done = False
for l in lines:
    out.append(l)
    if not done and l.startswith("ccflags-y += -DEXPECTED_HASH="):
        out.append("# injected by oppo_oplus_realme_sm8750: trust the official FinaSU manager via the second signature slot\n")
        out.append("KSU_EXPECTED_SIZE2 := %s\n" % size)
        out.append("KSU_EXPECTED_HASH2 := %s\n" % h)
        out.append("KSU_SECOND_SIGNATURE_RELEASE := 1\n")
        done = True
if not done:
    raise SystemExit("Kbuild anchor 'ccflags-y += -DEXPECTED_HASH=' not found")
p.write_text("".join(out), encoding="utf-8", newline="\n")
PY
grep -q '^KSU_EXPECTED_SIZE2 := ' "$KBUILD" && grep -q '^KSU_EXPECTED_HASH2 := ' "$KBUILD" && \
  grep -q '^KSU_SECOND_SIGNATURE_RELEASE := 1' "$KBUILD" || die "Kbuild 证书注入失败（上游结构可能已变化）"

# ---------------------------------------------------------------------------
# 5.5 SUSFS 2.4.0 sus_path UID filter 兼容（FinaSU 驱动侧缺省尚未接入）
# ---------------------------------------------------------------------------
if [ "$SUSFS_ENABLED" = "1" ] && [ -f "$KSU_DIR/kernel/extension/susfs.c" ] && [ -f "$KSU_DIR/kernel/manager/pkg_observer.c" ]; then
  if grep -q 'susfs_set_sus_path_uid_filter' "$KSU_DIR/kernel/extension/susfs.c" && \
     grep -q 'susfs_parse_sus_path_app_strings' "$KSU_DIR/kernel/manager/pkg_observer.c"; then
    log "FinaSU 源码已包含 sus_path UID filter 接入，跳过兼容注入"
  else
    "$PY" - "$KSU_DIR" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
sp = root / "kernel/extension/susfs.c"
pp = root / "kernel/manager/pkg_observer.c"
s = sp.read_text(encoding="utf-8")
old = "    case CMD_SUSFS_ADD_SUS_PATH_LOOP:\n        susfs_add_sus_path_loop(arg);\n        return 0;\n"
new = old + "    case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:\n        susfs_set_sus_path_uid_filter(arg);\n        return 0;\n"
if s.count(old) != 1:
    raise SystemExit("FinaSU sus_path supercall anchor changed")
sp.write_text(s.replace(old, new, 1), encoding="utf-8", newline="\n")

p = pp.read_text(encoding="utf-8")
old = "    susfs_parse_priority_app_strings();\n#endif\n"
new = old + "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n    susfs_parse_sus_path_app_strings();\n#endif\n"
if p.count(old) != 1:
    raise SystemExit("FinaSU package observer filter anchor changed")
pp.write_text(p.replace(old, new, 1), encoding="utf-8", newline="\n")
PY
    grep -q 'case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:' "$KSU_DIR/kernel/extension/susfs.c" && \
    grep -q 'susfs_parse_sus_path_app_strings();' "$KSU_DIR/kernel/manager/pkg_observer.c" || \
      die "FinaSU sus_path UID filter 兼容注入失败"
    log "compat: 已把 SUSFS 2.4.0 的 sus_path UID filter 命令与包变更刷新接入 FinaSU"
  fi
fi

# ---------------------------------------------------------------------------
# 6. defconfig：KSU 必需项与 hook 后端
# ---------------------------------------------------------------------------
append_cfg_if_missing() {
  local line="$1"
  grep -qxF "$line" "$DEFCONFIG" || echo "$line" >> "$DEFCONFIG"
}
# 二选一的 choice 配置：先清掉旧值再写入本次选择
sed -i '/^CONFIG_KSU_HOOK_TRACEPOINT=/d; /^CONFIG_KSU_HOOK_SUSFS_INLINE=/d' "$DEFCONFIG"
append_cfg_if_missing "CONFIG_KSU=y"
append_cfg_if_missing "CONFIG_KALLSYMS_ALL=y"
append_cfg_if_missing "CONFIG_KPROBES=y"
append_cfg_if_missing "CONFIG_EXT4_FS=y"
append_cfg_if_missing "$HOOK_CONFIG"

log "defconfig 已写入: CONFIG_KSU=y CONFIG_KALLSYMS_ALL=y CONFIG_KPROBES=y CONFIG_EXT4_FS=y $HOOK_CONFIG"

if [ -d "$KSU_DIR/.git" ]; then
  KSU_COMMIT="$(git -C "$KSU_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"
  KSU_COMMITS="$(git -C "$KSU_DIR" rev-list --count HEAD 2>/dev/null || echo 16)"
  log "FinaSU 集成完成: commit=$KSU_COMMIT KSU_VERSION=$((30000 + KSU_COMMITS))"
else
  log "FinaSU 集成完成（无 git 元数据，KSU_VERSION 回退 16 / v0.0.0-00000000@unknown）"
fi
