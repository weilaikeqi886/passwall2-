#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PW2 口令器 V3 —— 双版本（licensed / free）离线自解压安装介质构建器

产出（写入 release/，默认不覆盖已存在版本，传 --force 允许覆盖）：
  release/pw2token-v3-<ver>-licensed-x86_64.run
  release/pw2token-v3-<ver>-licensed-x86_64.tar.gz
  release/pw2token-v3-<ver>-licensed-x86_64.sha256
  release/pw2token-v3-<ver>-free-x86_64.run
  release/pw2token-v3-<ver>-free-x86_64.tar.gz
  release/pw2token-v3-<ver>-free-x86_64.sha256

精简离线包策略：
  仅打包 sing-box + geoview + v2ray-geoip + v2ray-geosite + libyaml/lyaml + coreutils-base64/nohup/timeout，
  完全移除 PassWall2、xray-core、chinadns-ng 等冗余包，安装包体积大幅瘦身！
"""
import argparse
import hashlib
import os
import shutil
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES_DIR = ROOT / "files"
RELEASE_DIR = ROOT / "release"

# 仅保留 V3 独立 sing-box 引擎所需的精简 apk 前缀
SLIM_APK_PREFIXES = (
    "sing-box-",
    "geoview-",
    "v2ray-geoip-",
    "v2ray-geosite-",
    "libyaml-",
    "lyaml-",
    "coreutils-base64-",
    "coreutils-nohup-",
    "coreutils-timeout-",
)

FORBIDDEN_MARKERS = (
    b"BEGIN PRIVATE KEY",
    b"BEGIN RSA PRIVATE KEY",
    b"BEGIN OPENSSH PRIVATE KEY",
    b"BEGIN EC PRIVATE KEY",
    b"MASTER_PASSPHRASE",
)
FORBIDDEN_NAMES = ("license_gen.py", "private.key", "id_ed25519")

RUN_HEADER_TMPL = """#!/bin/sh
# PW2 口令器 V3 离线自解压安装器 ({product}-{ver}-{edition}-x86_64)
set -e
ARCHIVE_LINE=$(awk '/^__ARCHIVE_BELOW__$/{{print NR + 1; exit 0;}}' "$0")
TMPDIR=$(mktemp -d /tmp/pw2token-v3-inst.XXXXXX)
trap 'rm -rf "$TMPDIR"' EXIT
tail -n +"$ARCHIVE_LINE" "$0" | tar -xzf - -C "$TMPDIR"
sh "$TMPDIR/install.sh"
exit 0
__ARCHIVE_BELOW__
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def security_scan(stage: Path) -> None:
    for p in stage.rglob("*"):
        if not p.is_file():
            continue
        if p.name in FORBIDDEN_NAMES:
            raise SystemExit(f"安全校验失败：禁止打入文件 {p}")
        if p.suffix == ".apk":
            continue
        data = p.read_bytes()
        for m in FORBIDDEN_MARKERS:
            if m in data:
                raise SystemExit(f"安全校验失败：{p} 含有敏感标记 {m!r}")


def write_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def copy_tree_lf(src: Path, dst: Path) -> None:
    text_exts = {".lua", ".sh", ".nft", ".html", ".js", ".json", ".uc", ".md", ".txt", ".pub", ""}
    for p in src.rglob("*"):
        rel = p.relative_to(src)
        target = dst / rel
        if p.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            if p.suffix.lower() in text_exts and p.name not in ("VERSION", "EDITION") or p.name in ("pw2token", "99-pw2token", "VERSION", "EDITION"):
                try:
                    content = p.read_text(encoding="utf-8").replace("\r\n", "\n")
                    write_lf(target, content)
                    continue
                except UnicodeDecodeError:
                    pass
            shutil.copy2(p, target)


def build_one(version: str, edition: str, apk_dir: Path | None, force: bool) -> None:
    base_name = f"pw2token-v3-{version}-{edition}-x86_64"
    out_tar = RELEASE_DIR / f"{base_name}.tar.gz"
    out_run = RELEASE_DIR / f"{base_name}.run"
    out_sha = RELEASE_DIR / f"{base_name}.sha256"

    if not force and (out_run.exists() or out_tar.exists()):
        raise SystemExit(f"目标产物已存在（传 --force 覆盖）：{out_run}")

    RELEASE_DIR.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="pw2v3_build_") as td:
        stage = Path(td)
        copy_tree_lf(FILES_DIR, stage / "payload" / "files")
        write_lf(stage / "payload" / "files" / "usr" / "share" / "pw2token" / "VERSION", version + "\n")
        write_lf(stage / "payload" / "files" / "usr" / "share" / "pw2token" / "EDITION", edition + "\n")

        # 注入核心脚本
        for fn in ("install.sh", "uninstall.sh", "README.md"):
            src = ROOT / fn
            if src.is_file():
                write_lf(stage / fn, src.read_text(encoding="utf-8").replace("\r\n", "\n"))

        # 精简离线 apk 拷贝
        apk_count = 0
        if apk_dir and apk_dir.is_dir():
            pkg_dst = stage / "payload" / "packages"
            pkg_dst.mkdir(parents=True, exist_ok=True)
            for apk in sorted(apk_dir.glob("*.apk")):
                if any(apk.name.startswith(pref) for pref in SLIM_APK_PREFIXES):
                    shutil.copy2(apk, pkg_dst / apk.name)
                    apk_count += 1

        security_scan(stage)

        # 生成 .tar.gz（规范权限，Linux 执行位）
        def tar_filter(ti: tarfile.TarInfo) -> tarfile.TarInfo:
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            if ti.isdir():
                ti.mode = 0o755
            elif ti.name.endswith((".sh", "/init.d/pw2token", "/iface/99-pw2token", "/cgi-bin/pw2token", "redirectd.lua", "cli.lua")):
                ti.mode = 0o755
            else:
                ti.mode = 0o644
            return ti

        with tarfile.open(out_tar, "w:gz", compresslevel=6) as tf:
            for item in sorted(stage.iterdir()):
                tf.add(item, arcname=item.name, filter=tar_filter)

        # 生成 .run 自解压离线安装器
        header = RUN_HEADER_TMPL.format(product="pw2token-v3", ver=version, edition=edition).encode("utf-8")
        with out_run.open("wb") as fout:
            fout.write(header)
            fout.write(out_tar.read_bytes())

        sha_lines = [
            f"{sha256_file(out_run)}  {out_run.name}",
            f"{sha256_file(out_tar)}  {out_tar.name}",
        ]
        write_lf(out_sha, "\n".join(sha_lines) + "\n")

        print(f"[OK] {edition:8s} | apks={apk_count} | .run={out_run.stat().st_size / 1048576:.2f} MiB | {out_run.name}")


def main() -> None:
    ap = argparse.ArgumentParser(description="构建 PW2 口令器 V3 双版本（licensed + free）离线包")
    ap.add_argument("--version", default="3.0.0", help="版本号，默认 3.0.0")
    ap.add_argument("--apk-dir", default="", help="包含 sing-box/geoview/geo/lyaml .apk 的离线目录（可选）")
    ap.add_argument("--force", action="store_true", help="允许覆盖同版本产物")
    args = ap.parse_args()

    apk_dir = Path(args.apk_dir) if args.apk_dir else None
    for ed in ("licensed", "free"):
        build_one(args.version, ed, apk_dir, args.force)


if __name__ == "__main__":
    main()
