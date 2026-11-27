#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Windows / Linux 开发机跑 Lua 授权测试（tests/license_test.lua）的引导脚本。

路由器真机请用 tests/license_test.sh（Lua + openssl 直接跑）。
本脚本仅用于没有 lua 解释器的开发机：
    pip install lupa
    python tests/license_test.py

依赖（开发机）：
    python3 + lupa            （Lua 运行时；pip install lupa）
    openssl                    （验签；Windows 可用 Git for Windows 自带的 openssl.exe）
    sha256sum                  （设备码算法；Windows 可用 Git for Windows 自带的 sha256sum.exe）

说明：lupa 的 dofile/os.getenv 在含中文的 Windows 路径下会因 ANSI 编码报
"Illegal byte sequence"，所以这里把被测模块 / fixture / 测试脚本复制到纯 ASCII
临时目录再跑（工程目录本身不做任何改动）。

测试用授权码 fixture（tests/fixtures/*.lic）由作者本机 SoftGate 生成器为**测试设备码**
签发：不含私钥/口令，仅用于验证兼容性，绑定的设备码在真实设备上不存在。
"""
import hashlib
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

HERE = Path(__file__).resolve().parent
PROJ = HERE.parent

# 与 tests/license_test.lua 中 setup_fake_hw() 的假硬件保持一致
FAKE_SERIAL = "00000000DEADBEEF"
FAKE_MID = "fake-machine-uuid-1234"
ETH0_MAC = "02:11:22:33:44:55"
WLAN0_MAC = "02:aa:bb:cc:dd:ee"
EMMC_CID = "FAKECID0001"


def expected_dev(hw):
    raw = "SoftGate|%s|%s|%s" % (FAKE_SERIAL, hw, FAKE_MID)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24].upper()


def short_path(p):
    """Windows 8.3 短路径：Lua io.popen 命令里带空格的 Program Files 路径会被
    cmd 的引号处理弄坏（'C:\\Program' is not recognized），短路径无空格最稳。"""
    if os.name != "nt":
        return p
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(1024)
        n = ctypes.windll.kernel32.GetShortPathNameW(str(p), buf, 1024)
        return buf.value if n else p
    except Exception:
        return p


def find_tool(name):
    p = shutil.which(name)
    if p:
        return short_path(p)
    win_candidates = [
        Path(r"C:\Program Files\Git\usr\bin") / (name + ".exe"),
        Path(r"C:\Program Files\Git\mingw64\bin") / (name + ".exe"),
    ]
    for c in win_candidates:
        if c.exists():
            return short_path(str(c))
    return None


def make_staging():
    """把被测模块/公钥/fixtures/测试脚本复制到纯 ASCII 路径（lupa 兼容）。"""
    stage = Path(tempfile.mkdtemp(prefix="pw2license-stage-"))
    dst_mod = stage / "files" / "usr" / "lib" / "lua" / "pw2license.lua"
    dst_pub = stage / "files" / "usr" / "share" / "pw2token" / "license.pub"
    dst_tests = stage / "tests"
    dst_mod.parent.mkdir(parents=True, exist_ok=True)
    dst_pub.parent.mkdir(parents=True, exist_ok=True)
    dst_tests.mkdir(parents=True, exist_ok=True)
    shutil.copy2(PROJ / "files" / "usr" / "lib" / "lua" / "pw2license.lua", dst_mod)
    shutil.copy2(PROJ / "files" / "usr" / "share" / "pw2token" / "license.pub", dst_pub)
    shutil.copy2(HERE / "license_test.lua", dst_tests / "license_test.lua")
    shutil.copytree(HERE / "fixtures", dst_tests / "fixtures")
    return stage


def main():
    try:
        from lupa import LuaRuntime
    except ImportError:
        print("[license_test] SKIP: 未安装 lupa（Windows 开发机运行需要：pip install lupa）")
        print("[license_test] 路由器真机请运行：sh tests/license_test.sh")
        return 0

    openssl = find_tool("openssl")
    sha256sum = find_tool("sha256sum")
    if not openssl or not sha256sum:
        print("[license_test] SKIP: 缺少 openssl 或 sha256sum（Windows 可安装 Git for Windows）")
        return 0
    # 让 Lua 里通过 io.popen 调用的 sha256sum/openssl 能找到（Git usr/bin 默认不在 PATH）
    env = dict(os.environ)
    env["PATH"] = str(Path(openssl).parent) + os.pathsep + str(Path(sha256sum).parent) \
        + os.pathsep + env.get("PATH", "")

    stage = make_staging()
    work = tempfile.mkdtemp(prefix="pw2license-test-")
    try:
        env.update({
            "PW2TEST_PROJ": str(stage).replace("\\", "/"),
            "PW2TEST_WORK": work.replace("\\", "/"),
            "PW2TEST_OPENSSL": openssl,
            "PW2TEST_SHA256": sha256sum,
            "PW2TEST_WINDOWS": "1",
            "PW2TEST_EXPECT_DEV": expected_dev(ETH0_MAC),
            "PW2TEST_EXPECT_DEV_FALLBACK": expected_dev(WLAN0_MAC),
            "PW2TEST_EXPECT_DEV_EMMC": expected_dev("emmc:" + EMMC_CID),
        })
        os.environ.update(env)

        print("[license_test] python", sys.version.split()[0])
        print("[license_test] openssl:", openssl)
        print("[license_test] sha256sum:", sha256sum)
        print("[license_test] stage:", stage)
        print("[license_test] workdir:", work)

        lua = LuaRuntime(unpack_returned_tuples=True)
        print("[license_test] lua:", lua.eval("_VERSION"))
        run = lua.eval("function(p) return dofile(p) end")
        result = run(str(stage / "tests" / "license_test.lua").replace("\\", "/"))

        def lget(k, default=None):
            try:
                v = result[k]
                return default if v is None else v
            except Exception:
                return default

        fails = int(lget("fail", 0))
        passes = int(lget("pass", 0))
        print("[license_test] %s: %d passed, %d failed" % (
            "PASS" if fails == 0 else "FAIL", passes, fails))
        fl = lget("failures")
        if fl is not None and fails:
            for i in range(1, fails + 1):
                try:
                    print("  FAIL:", fl[i])
                except Exception:
                    break
        return 0 if fails == 0 else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(stage, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
