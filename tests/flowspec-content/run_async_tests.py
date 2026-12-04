#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""After a full FRR build, exercise the actual queue/libfrr and backend adapter.
No root or real iptables changes. Test-only command substitution stays in a temp dir.
"""

import os
import pathlib
import shlex
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TEST = ROOT / "tests/flowspec-content"


def run(args, **kw):
    subprocess.run(args, check=True, **kw)


def main():
    flags = [
        "-std=gnu11",
        "-fms-extensions",
        "-DHAVE_CONFIG_H",
        "-I" + str(ROOT),
        "-I" + str(ROOT / "lib"),
    ]
    flags += shlex.split(os.environ.get("CPPFLAGS", ""))
    flags += shlex.split(
        subprocess.check_output(
            ["pkg-config", "--cflags", "libyang", "json-c"], text=True
        )
    )
    links = [
        "-L" + str(ROOT / "lib/.libs"),
        "-Wl,-rpath," + str(ROOT / "lib/.libs"),
        "-lfrr",
        "-ljson-c",
        "-lpthread",
        "-ldl",
        "-lm",
        "-latomic",
    ]
    links += shlex.split(os.environ.get("LDFLAGS", ""))
    cc = shlex.split(os.environ.get("CC", "cc"))
    with tempfile.TemporaryDirectory(prefix="fsc-tests-") as directory:
        tmp = pathlib.Path(directory)
        exe = tmp / "queue"
        engine = ROOT / "zebra/zebra_flowspec_queue.o"
        if os.environ.get("FSC_SANITIZE"):
            flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            engine = ROOT / "zebra/zebra_flowspec_queue.c"
        run(
            cc
            + flags
            + [str(TEST / "test_async_queue.c"), str(engine)]
            + links
            + ["-o", str(exe)]
        )
        for mode in range(1, 10):
            run([str(exe), str(mode)], timeout=12)
        native = ROOT / "zebra/zebra_flowspec_compile.c"
        if native.exists():
            src = (ROOT / "zebra/zebra_flowspec_iptables.c").read_text()
            start = src.index("/* Drop every capability")
            end = src.index("static int ipt(")
            src = (
                src[:start]
                + """extern int fsc_test_run(const char *, const char *const [], int);
#define run fsc_test_run
"""
                + src[end:]
            )
            adapter = tmp / "adapter.c"
            adapter.write_text(src)
            run(
                cc
                + flags
                + [
                    str(TEST / "test_native_lifecycle.c"),
                    str(adapter),
                    str(ROOT / "zebra/zebra_flowspec_compile.o"),
                ]
                + links
                + ["-o", str(tmp / "native")]
            )
            run([str(tmp / "native")], timeout=12)


if __name__ == "__main__":
    main()
