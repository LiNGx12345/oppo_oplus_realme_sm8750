#!/usr/bin/env python3
"""Build-side integration for LyraVoid/FinaSU on the OPPO/OnePlus/Realme trees.

FinaSU ships its driver inside the kernel tree and uses its own SUSFS Inline
backend.  Unlike the other KernelSU variants it does not consume the generic
KernelSU setup.sh or the 10_enable_susfs_for_ksu.patch.  Its manager also uses
a separate signing certificate, so the certificate of the official manager
from the same release is injected into the second trusted slot.

Only Python's standard library is required.  Network access is needed by
``install``; the other subcommands work on an already checked out workspace.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Iterable


UPSTREAM = "https://github.com/LyraVoid/FinaSU.git"
RELEASES_API = "https://api.github.com/repos/LyraVoid/FinaSU/releases"
FINASU_BRAND = "@LingLuo"
KSU_VERSION_OFFSET = 30000

SCRIPT_DIR = Path(__file__).resolve().parent
COMPAT_DIR = SCRIPT_DIR.parent / "finasu_compat"
CERT_EXTRACTOR = COMPAT_DIR / "extract_manager_cert.py"
DISABLE_PATH_HIDE = COMPAT_DIR / "disable_path_hide.py"

KERNEL_DIR_LINE = "KSU_KERNEL_DIR := $(srctree)/$(src)"
KERNEL_DIR_FIXED = (
    "KSU_KERNEL_DIR := $(if $(wildcard $(srctree)/$(src)/preinit/runner/runner.c),"
    "$(srctree)/$(src),$(src))"
)
VERSION_LINE = (
    "KSU_VERSION_FULL := v$(if $(KSU_VERSION_TAG),$(KSU_VERSION_TAG),unknown)"
    "-$(KSU_VERSION_SHA)@LingLuo"
)
FINASU_BUILD_CONFIG = {
    "CONFIG_ARM64": "y",
    "CONFIG_KSU": "y",
    "CONFIG_KSU_SUSFS": "y",
    "CONFIG_KSU_HOOK_SUSFS_INLINE": "y",
    "CONFIG_KALLSYMS_ALL": "y",
    "CONFIG_KPROBES": "y",
    "CONFIG_EXT4_FS": "y",
    "CONFIG_THREAD_INFO_IN_TASK": "y",
    "CONFIG_HEADERS_INSTALL": "y",
}


class SetupError(RuntimeError):
    """An expected setup failure with an actionable message."""


def info(message: str) -> None:
    print(f"[FinaSU] {message}", flush=True)


def write_utf8(path: Path, text: str) -> None:
    """Write UTF-8 without platform newline conversion."""

    path.write_bytes(text.encode("utf-8"))


def read_utf8(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SetupError(f"无法读取 {path}: {exc}") from exc


def run_git(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            ["git", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise SetupError(f"无法运行 git: {exc}") from exc
    if check and result.returncode != 0:
        raise SetupError(
            f"git {' '.join(args[:3])} 失败 (exit {result.returncode}): "
            f"{result.stderr.strip() or result.stdout.strip()}"
        )
    return result


def github_json(url: str, token: str | None) -> Any:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "oppo-sm8750-finasu-setup",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise SetupError(f"获取 FinaSU Release 信息失败 ({url}): {exc}") from exc


def select_manager_asset(release: dict[str, Any]) -> dict[str, Any] | None:
    """Pick the official repacked manager APK, preferring 64-bit devices."""

    ranked: list[tuple[int, dict[str, Any]]] = []
    for asset in release.get("assets", []):
        name = str(asset.get("name", ""))
        if not name.endswith("-release.apk") or "/" in name or "\\" in name:
            continue
        url = str(asset.get("browser_download_url", ""))
        if not url.startswith("https://github.com/LyraVoid/FinaSU/releases/download/"):
            continue
        lowered = name.lower()
        rank = 0
        if "arm64-v8a" in lowered or "arm64" in lowered:
            rank = 3
        elif "universal" in lowered:
            rank = 2
        elif any(word in lowered for word in ("armeabi", "x86", "armeabi-v7a")):
            rank = 1
        ranked.append((rank, asset))
    if not ranked:
        return None
    ranked.sort(key=lambda item: item[0], reverse=True)
    return ranked[0][1]


def find_release(token: str | None) -> tuple[dict[str, Any], dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    latest = github_json(f"{RELEASES_API}/latest", token)
    if isinstance(latest, dict) and not latest.get("draft", False):
        candidates.append(latest)
    if not any(select_manager_asset(item) for item in candidates):
        listed = github_json(f"{RELEASES_API}?per_page=15", token)
        if not isinstance(listed, list):
            raise SetupError("FinaSU Releases API 返回了非预期的数据")
        candidates = [
            item for item in listed
            if isinstance(item, dict) and not item.get("draft", False)
        ]
    for release in candidates:
        asset = select_manager_asset(release)
        if asset is not None:
            return release, asset
    raise SetupError("FinaSU 最新 Release 未找到官方 *-release.apk 管理器")


def download_manager(asset: dict[str, Any], dest_dir: Path) -> Path:
    name = str(asset["name"])
    url = str(asset["browser_download_url"])
    dest_dir.mkdir(parents=True, exist_ok=True)
    destination = dest_dir / name
    temp_name: str | None = None
    last_error: Exception | None = None
    for attempt in range(1, 4):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "oppo-sm8750-finasu-setup"})
            with urllib.request.urlopen(request, timeout=180) as response:
                with tempfile.NamedTemporaryFile(
                    mode="wb", dir=dest_dir, prefix=".finasu-manager-", suffix=".apk.part", delete=False
                ) as temporary:
                    temp_name = temporary.name
                    shutil.copyfileobj(response, temporary, length=1024 * 1024)
            if not zipfile.is_zipfile(temp_name):
                raise SetupError("下载的管理器不是有效 APK (ZIP)")
            with zipfile.ZipFile(temp_name) as archive:
                if "AndroidManifest.xml" not in archive.namelist():
                    raise SetupError("下载的 APK 缺少 AndroidManifest.xml")
            os.replace(temp_name, destination)
            temp_name = None
            return destination
        except (urllib.error.URLError, TimeoutError, OSError, zipfile.BadZipFile, SetupError) as exc:
            last_error = exc
            if temp_name:
                Path(temp_name).unlink(missing_ok=True)
                temp_name = None
            if attempt < 3:
                time.sleep(attempt * 2)
    raise SetupError(f"下载官方 FinaSU 管理器失败 ({url}): {last_error}")


def extract_manager_certificate(apk: Path) -> tuple[str, str]:
    try:
        result = subprocess.run(
            [sys.executable, str(CERT_EXTRACTOR), str(apk)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise SetupError(f"无法运行 APK 证书提取器: {exc}") from exc
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if result.returncode != 0 or not lines:
        detail = result.stderr.strip() or "APK 中没有 APK Signature Scheme v2/v3 证书"
        raise SetupError(f"无法从 {apk.name} 提取签名证书: {detail}")
    fields = lines[0].split()
    if len(fields) != 2 or not re.fullmatch(r"0x[0-9a-fA-F]{4,16}", fields[0]) or not re.fullmatch(
        r"[0-9a-fA-F]{64}", fields[1]
    ):
        raise SetupError(f"证书提取器返回了非预期格式: {lines[0]!r}")
    return fields[0].lower(), fields[1].lower()


def manager_version(name: str) -> int | None:
    match = re.search(r"_([0-9]+)(?:-[A-Za-z0-9._-]+)?-release\.apk$", name)
    return int(match.group(1)) if match else None


def append_github_env(values: dict[str, str]) -> None:
    """Expose values to later workflow steps without evaluating untrusted text."""

    targets = [
        (os.environ.get("GITHUB_ENV"), {**values}),
        (os.environ.get("GITHUB_OUTPUT"), {"ksuver": values["KSUVER"]}),
    ]
    for target, pairs in targets:
        if not target:
            continue
        with open(target, "a", encoding="utf-8", newline="\n") as stream:
            for key, value in pairs.items():
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) or "\n" in value or "\r" in value:
                    raise SetupError(f"拒绝写入非法的 GitHub 环境变量: {key}={value!r}")
                stream.write(f"{key}={value}\n")


def clone_upstream(workspace: Path) -> Path:
    repo = workspace / "KernelSU"
    if os.path.lexists(repo):
        raise SetupError(f"{repo} 已存在；请重新创建干净的 kernel_workspace 后再安装 FinaSU")
    workspace.mkdir(parents=True, exist_ok=True)
    info("克隆 LyraVoid/FinaSU ...")
    run_git(["clone", UPSTREAM, str(repo)])
    # FinaSU currently has no submodules, but keep the upstream checkout complete if one is added.
    run_git(["-C", str(repo), "submodule", "update", "--init", "--recursive"], check=False)
    return repo


def checkout_release(repo: Path, tag: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", tag):
        raise SetupError(f"非法的 FinaSU Release 标签: {tag!r}")
    info(f"检出 FinaSU {tag}（detached HEAD，锁定管理器对应的内核源码）...")
    run_git(["-C", str(repo), "checkout", "--detach", f"refs/tags/{tag}^{{commit}}"])
    head = run_git(["-C", str(repo), "rev-parse", "HEAD"]).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise SetupError(f"无法确认 FinaSU checkout 的提交: {head!r}")
    return head


def replace_link(link: Path, target: str) -> None:
    if link.is_symlink():
        if os.readlink(link) == target:
            return
        link.unlink()
    elif os.path.lexists(link):
        raise SetupError(f"{link} 已存在且不是符号链接，拒绝覆盖")
    link.symlink_to(target, target_is_directory=True)


def add_driver_to_kbuild(workspace: Path, repo: Path) -> None:
    common = workspace / "common"
    kernel = repo / "kernel"
    drivers = common / "drivers"
    makefile = drivers / "Makefile"
    kconfig = drivers / "Kconfig"
    if not drivers.is_dir() or not makefile.is_file() or not kconfig.is_file():
        raise SetupError("内核源码缺少 common/drivers/Makefile 或 Kconfig")

    driver_target = os.path.relpath(kernel, drivers).replace(os.sep, "/")
    replace_link(drivers / "kernelsu", driver_target)
    info(f"已链接内置驱动 common/drivers/kernelsu -> {driver_target}")

    # Keep the uapi/header links aligned with FinaSU's in-tree integration.
    uapi = repo / "uapi"
    kernel_uapi = kernel / "uapi"
    if uapi.is_dir() and not os.path.lexists(kernel_uapi):
        replace_link(kernel_uapi, "../uapi")
    include_dir = kernel / "include"
    if include_dir.is_dir():
        for header in sorted(include_dir.glob("*.h")):
            destination = kernel / header.name
            if not os.path.lexists(destination):
                replace_link(destination, f"include/{header.name}")

    text = read_utf8(makefile)
    if not re.search(r"^.*obj-[^\n]*CONFIG_KSU[^\n]*kernelsu/", text, re.MULTILINE):
        if text and not text.endswith("\n"):
            text += "\n"
        text += "\nobj-$(CONFIG_KSU) += kernelsu/\n"
        write_utf8(makefile, text)
    info("已在 drivers/Makefile 注册 obj-$(CONFIG_KSU) += kernelsu/")

    text = read_utf8(kconfig)
    source_line = 'source "drivers/kernelsu/Kconfig"'
    if source_line not in text:
        lines = text.splitlines(keepends=True)
        endmenus = [index for index, line in enumerate(lines) if line.strip() == "endmenu"]
        if not endmenus:
            raise SetupError("drivers/Kconfig 中没有 endmenu，无法注册 FinaSU 的 Kconfig")
        position = endmenus[-1]
        indent = lines[position][: len(lines[position]) - len(lines[position].lstrip())]
        lines.insert(position, f"{indent}{source_line}\n")
        write_utf8(kconfig, "".join(lines))
    info("已在 drivers/Kconfig 引入 FinaSU Kconfig")


def inject_manager_certificate(kernel: Path, cert_size: str, cert_hash: str) -> None:
    if not re.fullmatch(r"0x[0-9a-fA-F]{4,16}", cert_size):
        raise SetupError(f"证书长度格式错误: {cert_size!r}")
    cert_hash = cert_hash.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", cert_hash):
        raise SetupError(f"证书 SHA-256 格式错误: {cert_hash!r}")
    kbuild = kernel / "Kbuild"
    text = read_utf8(kbuild)
    lines = text.splitlines(keepends=True)
    positions = [index for index, line in enumerate(lines) if line.startswith("ccflags-y += -DEXPECTED_HASH=")]
    if not positions:
        raise SetupError("FinaSU kernel/Kbuild 缺少 EXPECTED_HASH 锚点，无法注入官方管理器证书")

    expected = {
        "KSU_EXPECTED_SIZE2": cert_size.lower(),
        "KSU_EXPECTED_HASH2": cert_hash,
        "KSU_SECOND_SIGNATURE_RELEASE": "1",
    }
    existing = {}
    for name in expected:
        match = re.search(rf"^{name}\s*:?=\s*(\S+)", text, re.MULTILINE)
        if match:
            existing[name] = match.group(1)
    if existing:
        normalized = {key: value.lower() for key, value in existing.items()}
        wanted = {key: value.lower() for key, value in expected.items()}
        if normalized != wanted:
            raise SetupError(f"Kbuild 已注入不同的第二签名证书: {existing}")
        info("官方 FinaSU 管理器证书已存在，保持不变")
        return

    block = (
        "# Official FinaSU manager certificate; injected by scripts/finasu/setup.py\n"
        f"KSU_EXPECTED_SIZE2 := {cert_size.lower()}\n"
        f"KSU_EXPECTED_HASH2 := {cert_hash}\n"
        "KSU_SECOND_SIGNATURE_RELEASE := 1\n"
    )
    lines.insert(positions[0] + 1, block)
    write_utf8(kbuild, "".join(lines))
    info(f"已注入官方管理器第二签名证书: {cert_size.lower()} {cert_hash}")


def support_kernel_dir_override(kernel: Path) -> None:
    kbuild = kernel / "Kbuild"
    text = read_utf8(kbuild)
    if KERNEL_DIR_LINE in text:
        text = text.replace(KERNEL_DIR_LINE, KERNEL_DIR_FIXED, 1)
        write_utf8(kbuild, text)
        info("已让 KSU_KERNEL_DIR 兼容独立 output 目录 (O=out)")
    elif KERNEL_DIR_FIXED in text:
        info("KSU_KERNEL_DIR 已兼容独立 output 目录，保持不变")
    else:
        # Upstream may replace the relative-path calculation entirely.  Only
        # rewrite the known 6.12 failure mode; never invent a new build rule.
        info("未发现旧的 KSU_KERNEL_DIR 相对路径写法，跳过 O=out 适配")


def set_finasu_brand(kernel: Path) -> None:
    kbuild = kernel / "Kbuild"
    text = read_utf8(kbuild)
    if "@$(KSU_VERSION_BRANCH)" in text:
        text = text.replace("@$(KSU_VERSION_BRANCH)", FINASU_BRAND)
        write_utf8(kbuild, text)
    elif FINASU_BRAND not in text:
        raise SetupError("FinaSU kernel/Kbuild 中找不到版本分支占位 $(KSU_VERSION_BRANCH), 上游版本格式可能已改变")
    if VERSION_LINE not in text:
        raise SetupError("FinaSU kernel/Kbuild 的版本描述与预期不符，无法确认 FinaSU 标识")
    info(f"已确认 FinaSU 内核版本标识使用 {FINASU_BRAND}")


def prepare(workspace: Path, cert_size: str, cert_hash: str) -> None:
    common = workspace / "common"
    repo = workspace / "KernelSU"
    kernel = repo / "kernel"
    if not common.is_dir() or not kernel.is_dir():
        raise SetupError("工作区必须是包含 common/ 和 KernelSU/kernel/ 的内核源码树")
    kconfig = read_utf8(kernel / "Kconfig")
    if not re.search(r"^[ \t]*config KSU_HOOK_SUSFS_INLINE\b", kconfig, re.MULTILINE):
        raise SetupError("当前 FinaSU 内核不支持 SUSFS Inline 后端 (缺少 KSU_HOOK_SUSFS_INLINE)")
    inline_check = kernel / "tools" / "check_susfs_inline.sh"
    if not inline_check.is_file() or not os.access(inline_check, os.X_OK):
        raise SetupError("FinaSU 缺少可执行的 kernel/tools/check_susfs_inline.sh，拒绝编译不受支持的组合")
    if not (kernel / "extension" / "susfs.c").is_file():
        raise SetupError("FinaSU 缺少内置 SUSFS 实现 kernel/extension/susfs.c")
    if not re.search(r"^config KSU_SUSFS\b", kconfig, re.MULTILINE):
        raise SetupError("FinaSU kernel/Kconfig 缺少内置 KSU_SUSFS 配置；不能改用旧的外挂补丁")
    info("已确认 FinaSU 内置 SUSFS Inline 后端与检查工具")

    add_driver_to_kbuild(workspace, repo)
    inject_manager_certificate(kernel, cert_size, cert_hash)
    support_kernel_dir_override(kernel)

    # The old external driver patch is intentionally not used.  These helpers
    # run after the generic kernel-side SUSFS patch has been applied (see
    # link_uid_filter), so the optional integration cannot race with patching.
    brand_check = subprocess.run(
        [sys.executable, str(DISABLE_PATH_HIDE)], cwd=workspace, check=False
    )
    if brand_check.returncode != 0:
        raise SetupError("禁用独立 Path Hide 失败：上游 FinaSU path_hide.c 布局已变化")
    set_finasu_brand(kernel)


def link_uid_filter(workspace: Path) -> bool:
    """Connect FinaSU's built-in SUSFS driver to the R28 path UID filter."""

    repo = workspace / "KernelSU"
    extension = repo / "kernel" / "extension" / "susfs.c"
    observer = repo / "kernel" / "manager" / "pkg_observer.c"
    marker = workspace / ".finasu_uid_filter_enabled"
    marker.unlink(missing_ok=True)
    if not extension.is_file() or not observer.is_file():
        info("此 FinaSU 版本没有独立 SUSFS 胶水文件，跳过可选的 UID 过滤适配")
        return False

    extension_text = read_utf8(extension)
    old_case = (
        "    case CMD_SUSFS_ADD_SUS_PATH_LOOP:\n"
        "        susfs_add_sus_path_loop(arg);\n"
        "        return 0;\n"
    )
    new_case = (
        "    case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:\n"
        "        susfs_set_sus_path_uid_filter(arg);\n"
        "        return 0;\n"
    )
    if "case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:" in extension_text:
        if new_case not in extension_text:
            raise SetupError("FinaSU extension/susfs.c 已有 UID 过滤分支但内容与预期不符")
    else:
        if extension_text.count(old_case) != 1:
            raise SetupError("FinaSU sus_path supercall anchor changed (extension/susfs.c)")
        write_utf8(extension, extension_text.replace(old_case, old_case + new_case, 1))

    observer_text = read_utf8(observer)
    if "susfs_parse_sus_path_app_strings();" not in observer_text:
        old_observer = "    susfs_parse_priority_app_strings();\n#endif\n"
        new_observer = (
            "    susfs_parse_priority_app_strings();\n#endif\n"
            "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
            "    susfs_parse_sus_path_app_strings();\n"
            "#endif\n"
        )
        if observer_text.count(old_observer) != 1:
            raise SetupError("FinaSU package observer filter anchor changed (manager/pkg_observer.c)")
        write_utf8(observer, observer_text.replace(old_observer, new_observer, 1))
    driver_kconfig = read_utf8(repo / "kernel" / "Kconfig")
    if re.search(r"^config KSU_SUSFS_PRIORITY_UID_FILTER\b", driver_kconfig, re.MULTILINE):
        write_utf8(marker, "CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER=y\n")
        info("已将 SUSFS sus_path UID 过滤接入 FinaSU，并标记启用 KSU_SUSFS_PRIORITY_UID_FILTER")
    else:
        info("已将 SUSFS sus_path UID 过滤接入 FinaSU（此驱动版本无需额外 Kconfig 开关）")
    return True


def check_builtin(patch: Path, kernel_dir: Path) -> None:
    """Check that the chosen kernel-side SUSFS patch exports FinaSU's symbols."""

    patch_text = read_utf8(patch)
    kernel = kernel_dir.resolve()
    if not kernel.is_dir():
        raise SetupError(f"FinaSU kernel 目录不存在: {kernel}")

    strip = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
    symbol_pattern = (
        r"(?:_*ksu|my)_[A-Za-z0-9_]+|fake_status(?:_[A-Za-z0-9_]+)?|initialize_fake_status"
    )
    symbol = re.compile(r"\b(?:" + symbol_pattern + r")\b")
    local_static = re.compile(
        r"^[ \t]*static\b[^;{}()=]*?\b(?:" + symbol_pattern + r")\b[ \t]*(?:\[|=|;|\()",
        re.MULTILINE,
    )

    required: set[str] = set()
    for section in re.split(r"(?=^diff --git )", patch_text, flags=re.MULTILINE):
        if not section.strip():
            continue
        match = re.match(r"^diff --git a/(.+?) b/", section)
        path = match.group(1) if match else ""
        if path.startswith("scripts/"):
            continue  # host tools are not part of the guest kernel
        added = "\n".join(
            line[1:] for line in section.splitlines()
            if line.startswith("+") and not line.startswith("+++")
        )
        cleaned = strip.sub(" ", added)
        local_names = set(local_static.findall(cleaned))
        normalized = re.sub(r"\s+", " ", cleaned)
        required.update(set(symbol.findall(normalized)) - local_names)

    if not required:
        raise SetupError("未能从内核侧 SUSFS 补丁提取任何 KSU 符号，补丁格式可能已改变")
    available = ""
    for pattern in ("*.c", "*.h"):
        for source in kernel.rglob(pattern):
            if source.is_file():
                available += "\n" + strip.sub(" ", read_utf8(source))
    missing = sorted(name for name in required if not re.search(r"\b" + re.escape(name) + r"\b", available))
    if missing:
        raise SetupError(
            "FinaSU 内置 SUSFS 实现缺少内核侧补丁引用的符号: " + ", ".join(missing) +
            "。请检查 FinaSU Release 与 susfs4oki 分支是否配套"
        )
    info(f"内置 SUSFS 符号校验通过: 补丁引用的 {len(required)} 个 KSU 符号均存在")


def check_build_config(config: Path) -> None:
    """Reject a final .config that would disable or break FinaSU preinit."""

    text = read_utf8(config)
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        match = re.fullmatch(r"(CONFIG_[A-Za-z0-9_]+)=(.*)", line)
        if match:
            values[match.group(1)] = match.group(2)
            continue
        unset = re.fullmatch(r"# (CONFIG_[A-Za-z0-9_]+) is not set", line)
        if unset:
            values[unset.group(1)] = "n"

    problems = [
        f"{name}={values.get(name, '<未设置>')}，需要 {expected}"
        for name, expected in FINASU_BUILD_CONFIG.items()
        if values.get(name) != expected
    ]
    if values.get("CONFIG_KSU_HOOK_TRACEPOINT") == "y":
        problems.append("CONFIG_KSU_HOOK_TRACEPOINT=y，与 CONFIG_KSU_HOOK_SUSFS_INLINE=y 冲突")
    if problems:
        raise SetupError(
            f"最终内核配置不满足 FinaSU 构建要求 ({config}): " + "; ".join(problems) +
            "。请确认 finasu 分支写入 HEADERS_INSTALL/KPROBES/EXT4_FS 等配置，"
            "并在运行 make 时传入 KSU_REQUIRE_PREINIT=1"
        )
    info(
        "最终构建配置校验通过: ARM64、KSU、KSU_SUSFS、SUSFS Inline、KALLSYMS_ALL、"
        "KPROBES、EXT4_FS、THREAD_INFO_IN_TASK、HEADERS_INSTALL 均已启用"
    )


def install(args: argparse.Namespace) -> int:
    workspace = Path(args.workspace).resolve()
    manager_dir = Path(args.manager_dir).resolve() if args.manager_dir else workspace.parent / "manager-artifacts"
    if not CERT_EXTRACTOR.is_file() or not DISABLE_PATH_HIDE.is_file():
        raise SetupError("scripts/finasu_compat 辅助脚本不完整")
    token = os.environ.get("GH_TOKEN") or None
    release, asset = find_release(token)
    tag = str(release.get("tag_name", ""))
    if not tag:
        raise SetupError("FinaSU Release 缺少 tag_name")
    asset_name = str(asset["name"])
    info(f"官方 FinaSU 最新 Release: {tag} / {asset_name}")
    apk = download_manager(asset, manager_dir)
    cert_size, cert_hash = extract_manager_certificate(apk)
    info(f"已下载官方管理器 {apk}，签名证书 {cert_size} {cert_hash}")

    repo = clone_upstream(workspace)
    head = checkout_release(repo, tag)
    commits = int(run_git(["-C", str(repo), "rev-list", "--count", "HEAD"]).stdout.strip())
    ksuver = str(KSU_VERSION_OFFSET + commits)
    expected_manager = manager_version(asset_name)
    info(f"内核源码 {tag} @ {head}: {commits} commits -> KSUVER={ksuver}")
    if expected_manager is None:
        info(f"提示: 无法从管理器文件名推断版本，请确认 {asset_name} 与 {tag} 配套")
    elif expected_manager != int(ksuver):
        info(
            f"警告: 官方管理器文件名版本 {expected_manager} 与内核版本 {ksuver} 不同；"
            "请确认 Release 工作流是否仍在同一提交上打包，若不匹配请先不要刷入"
        )
    else:
        info(f"官方管理器与内核版本一致: {ksuver}")

    prepare(workspace, cert_size, cert_hash)
    if args.github_env:
        values = {
            "KSUVER": ksuver,
            "KSU_COMMIT_SHA": head,
            "FINASU_RELEASE_TAG": tag,
        }
        if expected_manager is not None:
            values["MANAGER_VERSION"] = str(expected_manager)
        append_github_env(values)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    install_parser = commands.add_parser("install", help="下载官方管理器并安装匹配的 FinaSU 源码")
    install_parser.add_argument("--workspace", required=True, help="包含 common/ 的内核工作区")
    install_parser.add_argument("--manager-dir", help="官方 APK 的保存目录")
    install_parser.add_argument("--github-env", action="store_true", help="将版本信息写入 GITHUB_ENV/GITHUB_OUTPUT")
    install_parser.set_defaults(handler=install)

    prepare_parser = commands.add_parser("prepare", help="在已检出的 FinaSU 源码上执行本地集成")
    prepare_parser.add_argument("--workspace", required=True)
    prepare_parser.add_argument("--cert-size", required=True)
    prepare_parser.add_argument("--cert-hash", required=True)
    prepare_parser.set_defaults(handler=lambda args: (prepare(Path(args.workspace).resolve(), args.cert_size, args.cert_hash), 0)[1])

    link_parser = commands.add_parser("link-uid-filter", help="将 SUSFS 2.4.0 R28+ 的 sus_path UID 过滤接入 FinaSU")
    link_parser.add_argument("--workspace", required=True)
    link_parser.set_defaults(handler=lambda args: (link_uid_filter(Path(args.workspace).resolve()), 0)[1])

    check_parser = commands.add_parser("check-builtin", help="校验内核侧 SUSFS 补丁与 FinaSU 内置驱动符号")
    check_parser.add_argument("--patch", required=True)
    check_parser.add_argument("--kernel-dir", required=True)
    check_parser.set_defaults(handler=lambda args: (check_builtin(Path(args.patch), Path(args.kernel_dir)), 0)[1])

    config_parser = commands.add_parser("check-build-config", help="校验生成后的 .config 是否满足 FinaSU preinit 与 Inline 构建要求")
    config_parser.add_argument("--config", required=True, help="make gki_defconfig 生成的 out/.config")
    config_parser.set_defaults(handler=lambda args: (check_build_config(Path(args.config)), 0)[1])
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.handler(args))
    except SetupError as exc:
        print(f"[FinaSU] 错误: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
