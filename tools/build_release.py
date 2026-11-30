#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""构建口令器双版本安装介质（需授权版 + 免授权版）。

用法：
    python tools/build_release.py                  # 按 files/usr/share/pw2token/VERSION 构建
    python tools/build_release.py --version 0.6.4
    python tools/build_release.py --template release/passwall2-token-0.6.3-licensed
    python tools/build_release.py --force          # 允许覆盖同版本目录（默认拒绝）

构建产物（本地长期保留，不删除旧版本）：
    release/passwall2-token-<版本>-licensed/  + -x86_64.run / .tar.gz / .sha256
    release/passwall2-token-<版本>-free/      + -x86_64.run / .tar.gz / .sha256

说明：
- 以某个已存在的 release 目录为模板，复用其 payload/packages（PassWall2/核心依赖）
  与 .run 自解压外壳；只替换口令器运行文件、EDITION 标记和版本号；
- licensed：写入 EDITION=licensed，启用授权门禁；
- free：写入 EDITION=free，跳过授权门禁（管理页隐藏授权页，其余功能相同）；
- 私钥/生成器/授权码绝不进入发布包。
"""
import argparse
import hashlib
import io
import os
import re
import shutil
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELEASE = ROOT / "release"
PROJECT_VERSION_FILE = ROOT / "files" / "usr" / "share" / "pw2token" / "VERSION"


def read_first(path):
    try:
        return path.read_text(encoding="utf-8").splitlines()[0].strip()
    except Exception:
        return ""


def find_template():
    candidates = []
    for p in RELEASE.glob("passwall2-token-*-licensed"):
        if (p / "payload" / "packages").is_dir() and (p / "payload" / "files").is_dir():
            candidates.append(p)
    if not candidates:
        raise SystemExit("找不到可复用 payload/packages 的 release 目录；请先保留一个旧版本")
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def sync_source_version(version):
    """把口令器/安装包/前端缓存版本统一到同一版本号。"""
    (ROOT / "files" / "usr" / "share" / "pw2token" / "VERSION").write_text(
        version + "\n", encoding="utf-8", newline="\n")
    for rel in ["files/usr/lib/lua/pw2token.lua", "files/usr/lib/lua/pw2license.lua"]:
        p = ROOT / rel
        s = p.read_text(encoding="utf-8")
        s = re.sub(r'M\.VERSION = "[0-9.]+"', f'M.VERSION = "{version}"', s, count=1)
        p.write_text(s, encoding="utf-8", newline="\n")
    p = ROOT / "files" / "www" / "pw2token" / "admin.html"
    s = p.read_text(encoding="utf-8")
    s = re.sub(r"admin\.js\?v=[0-9.]+", f"admin.js?v={version}", s)
    p.write_text(s, encoding="utf-8", newline="\n")
    p = ROOT / "files" / "www" / "luci-static" / "resources" / "view" / "pw2token" / "main.js"
    s = p.read_text(encoding="utf-8")
    s = re.sub(r"v=[0-9.]+'", f"v={version}'", s, count=1)
    p.write_text(s, encoding="utf-8", newline="\n")


def patch_edition_copy(install_sh):
    """确保 install.sh 会安装 EDITION 文件。"""
    s = install_sh.read_text(encoding="utf-8")
    if "usr/share/pw2token/EDITION" not in s:
        s = s.replace(
            "cp -a usr/share/pw2token/VERSION /usr/share/pw2token/VERSION",
            "cp -a usr/share/pw2token/VERSION /usr/share/pw2token/VERSION\n"
            "cp -a usr/share/pw2token/EDITION /usr/share/pw2token/EDITION",
            1,
        )
        s = s.replace(
            "/usr/share/pw2token/cli.lua /usr/share/pw2token/api.lua",
            "/usr/share/pw2token/EDITION /usr/share/pw2token/cli.lua /usr/share/pw2token/api.lua",
            1,
        )
    install_sh.write_text(s, encoding="utf-8", newline="\n")


def patch_free_docs(stage):
    # README：先做通用替换，再插入正确的免授权版说明（避免把说明中的“需授权版”也替换坏）
    p = stage / "README.md"
    s = p.read_text(encoding="utf-8")
    s = s.replace("需授权版单包安装介质", "免授权版单包安装介质")
    s = s.replace("（需授权版）", "（免授权版/非授权版）")
    s = s.replace(" / **离线一机一码授权**", "")
    s = s.replace("离线一机一码授权；", "")
    s = s.replace("需授权版", "免授权版")
    s = s.replace("授权码生成器/私钥**不随包分发**", "本版无授权码，无需生成器")
    s = re.sub(
        r"## 免授权版（首次使用必读）.*?\n---\n\n## 一、",
        "## 免授权版说明\n\n"
        "> 本包是**免授权版（非授权版）**：无需设备码/授权码，安装后直接使用。\n"
        "> 功能与需授权版一致，只是没有授权门禁；管理页不显示「授权」页。\n"
        "> 其余安装、节点、门户、WebRTC 开关等使用方式与授权版相同。\n\n"
        "---\n\n## 一、",
        s,
        count=1,
        flags=re.S,
    )
    p.write_text(s, encoding="utf-8", newline="\n")

    # INSTALL.txt：去掉授权导入段落
    p = stage / "INSTALL.txt"
    s = p.read_text(encoding="utf-8")
    s = s.replace("PassWall2 口令器 需授权版", "PassWall2 口令器 免授权版")
    s = re.sub(
        r"【需授权版：首次安装后必须先导入授权码】.*?--------------------------------------------------------------------\n",
        "【免授权版：无需授权码，安装后直接使用】\n"
        "--------------------------------------------------------------------\n",
        s,
        count=1,
        flags=re.S,
    )
    s = s.replace("需授权版", "免授权版")
    p.write_text(s, encoding="utf-8", newline="\n")


def build_run(stage_name, tar_path, template_run, out_run, old_token, new_token):
    raw = template_run.read_bytes()
    m = re.search(rb"OFFSET=(\d+)", raw[:4096])
    if not m:
        raise SystemExit("模板 .run 缺少 OFFSET 头")
    stub_len = int(m.group(1))
    stub = raw[:stub_len].decode("utf-8")
    # 逐个替换 release 目录名（从模板 stage 名到新 stage 名）
    names = re.findall(r"passwall2-token-[0-9A-Za-z._-]+-licensed", stub)
    for old in sorted(set(names), key=len, reverse=True):
        stub = stub.replace(old, stage_name)
    if old_token:
        stub = stub.replace(old_token, new_token)
    stub = re.sub(r"OFFSET=\d+", "OFFSET=" + "0" * 10, stub)
    new_len = len(stub.encode("utf-8"))
    stub = stub.replace("OFFSET=" + "0" * 10, "OFFSET=" + f"{new_len:010d}")
    out_run.write_bytes(stub.encode("utf-8") + tar_path.read_bytes())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default=read_first(PROJECT_VERSION_FILE))
    ap.add_argument("--template")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    version = args.version.strip()
    if not version or not re.match(r"^\d+\.\d+\.\d+$", version):
        raise SystemExit(f"版本号需形如 0.6.4，当前: {version!r}")
    project_ver = read_first(PROJECT_VERSION_FILE)
    if project_ver != version:
        print(f"提示: files/usr/share/pw2token/VERSION={project_ver}，将用 --version={version} 打包；"
              f"请确认代码里 M.VERSION 等已同步")
    sync_source_version(version)
    template = Path(args.template) if args.template else find_template()
    if not (template / "payload" / "packages").is_dir():
        raise SystemExit(f"模板目录缺少 payload/packages: {template}")
    template_ver = read_first(template / "VERSION").split()[0] if (template / "VERSION").exists() else ""
    template_plugin = read_first(template / "payload" / "files" / "usr" / "share" / "pw2token" / "VERSION")
    template_run = RELEASE / (template.name + "-x86_64.run")
    if not template_run.exists():
        raise SystemExit(f"模板 .run 不存在: {template_run}")

    for edition in ("licensed", "free"):
        stage_name = f"passwall2-token-{version}-{edition}"
        stage = RELEASE / stage_name
        if stage.exists() and not args.force:
            raise SystemExit(f"目录已存在: {stage}（防止覆盖历史版本；确定覆盖请加 --force）")
        if stage.exists():
            shutil.rmtree(stage)
        shutil.copytree(template, stage)

        # 替换运行文件与版本标记
        shutil.rmtree(stage / "payload" / "files")
        shutil.copytree(ROOT / "files", stage / "payload" / "files")
        (stage / "VERSION").write_text(f"{version}-{edition}\nx86_64\n", encoding="utf-8", newline="\n")
        (stage / "payload" / "files" / "usr" / "share" / "pw2token" / "EDITION").write_text(
            edition + "\n", encoding="utf-8", newline="\n")

        # 替换文档/脚本中的旧版本号
        for rel in ["install.sh", "uninstall.sh", "README.md", "INSTALL.txt"]:
            p = stage / rel
            if not p.exists():
                continue
            s = p.read_text(encoding="utf-8")
            if template_ver:
                s = s.replace(template_ver, f"{version}-{edition}")
            if template_plugin and template_plugin != project_ver:
                s = s.replace(template_plugin, project_ver)
            p.write_text(s, encoding="utf-8", newline="\n")

        patch_edition_copy(stage / "install.sh")

        if edition == "free":
            patch_free_docs(stage)
            # 免授权版安装脚本：去掉 openssl 硬依赖与授权导入步骤
            p = stage / "install.sh"
            s = p.read_text(encoding="utf-8")
            s = s.replace("需授权版", "免授权版")
            s = s.replace("尚未导入授权码（功能已锁定）", "免授权版无需授权码，功能直接可用")
            s = s.replace(
                'command -v openssl >/dev/null 2>&1 || fail "缺少 openssl（授权校验依赖）：请先执行 apk add openssl-util 后重试。"',
                'command -v openssl >/dev/null 2>&1 || say "免授权版无需 openssl（仅授权版用它验签）"',
            )
            s = s.replace(
                "printf ' 口令器      : 已安装并启动（首次安装未授权、强制门户默认关闭）\\n'",
                "printf ' 口令器      : 已安装并启动（免授权版，无需授权码；首次安装强制门户默认关闭）\\n'",
            )
            s = s.replace(
                "printf ' 授权        : 免授权版，未导入授权码时功能锁定\\n'\n"
                "printf '               1) 口令器 → 授权：复制设备码发给作者\\n'\n"
                "printf '               2) 作者用 SoftGate 授权码生成器签发（生成器不随包分发）\\n'\n"
                "printf '               3) 把 SG1. 授权码粘贴到「授权」页 → 导入并生效\\n'",
                "printf ' 授权        : 免授权版，无需授权码，直接使用\\n'",
            )
            p.write_text(s, encoding="utf-8", newline="\n")

        tar_path = RELEASE / f"{stage_name}-x86_64.tar.gz"
        if tar_path.exists():
            tar_path.unlink()
        subprocess.run(["tar", "-czf", str(tar_path), "-C", str(RELEASE), stage_name], check=True)
        run_path = RELEASE / f"{stage_name}-x86_64.run"
        build_run(stage_name, tar_path, template_run, run_path, template_ver, f"{version}-{edition}")
        for p in (run_path, tar_path):
            h = hashlib.sha256(p.read_bytes()).hexdigest()
            (Path(str(p) + ".sha256")).write_text(f"{h}  {p.name}\n", encoding="ascii", newline="\n")
            print(p.name, p.stat().st_size, h)
        # 校验 .run 可解出正确顶层
        raw = run_path.read_bytes()
        off = int(re.search(rb"OFFSET=(\d+)", raw[:4096]).group(1))
        with tarfile.open(fileobj=io.BytesIO(raw[off:]), mode="r:gz") as tf:
            names = tf.getnames()
        assert names[0] in (stage_name, stage_name + "/"), names[0]
        print(f"  {edition}: tar entries={len(names)}, top={names[0]}")


if __name__ == "__main__":
    main()
