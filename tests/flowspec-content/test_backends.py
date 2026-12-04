#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the rule compiler and helper without changing kernel state.
No root, BGP session or kernel changes required.
"""

import ctypes as C
import importlib.util
import os
import pathlib
import shlex
import random
import struct
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
ROOT = (
    HERE.parents[2]
    if HERE.parent.name == "flowspec-content"
    else HERE.parent / "frr-integrated"
)
HELPER = ROOT / "tools/flowspec_iptables_helper.py"
if not HELPER.exists():
    HELPER = ROOT.parent / "frr-helper/tools/flowspec_iptables_helper.py"
NATIVE = ROOT / "zebra/zebra_flowspec_compile.c"
if not NATIVE.exists():
    NATIVE = ROOT.parent / "frr-integrated/zebra/zebra_flowspec_compile.c"


class Spec(C.Structure):
    _fields_ = [
        ("argv", C.c_char_p * 256),
        ("argc", C.c_uint),
        ("used", C.c_size_t),
        ("text", C.c_char * 32768),
    ]


class Plan(C.Structure):
    _fields_ = [
        ("spec", Spec * 2),
        ("count", C.c_uint),
        ("redirect", C.c_bool),
        ("target", C.c_char * 64),
    ]


if HELPER.exists():
    desc = importlib.util.spec_from_file_location("helper", HELPER)
    helper = importlib.util.module_from_spec(desc)
    desc.loader.exec_module(helper)
else:
    helper = None


def num(kind, value, op=0x81, width=1):
    return bytes(
        [kind, op | ({1: 0, 2: 0x10, 4: 0x20, 8: 0x30}[width])]
    ) + value.to_bytes(width, "big")


def pc(content=b"XX", mask=None, otype=2, offset=0):
    if mask is None:
        mask = b"\xff" * len(content)
    return (
        bytes([14, 0x10 | otype])
        + offset.to_bytes(2, "big")
        + bytes([len(content)])
        + content
        + mask
    )


BASE = bytes.fromhex("01200a140002") + num(3, 17) + num(5, 9000, width=2)


def action(rate=0, subtype=6):
    return bytes([0x80, subtype, 0, 0]) + struct.pack("!f", rate)


def eval_bpf(code, packet):
    parts = code.split(",")
    ins = [list(map(int, p.split())) for p in parts[1:]]
    assert int(parts[0]) == len(ins)
    a = x = pcounter = 0
    mem = {}
    while pcounter < len(ins):
        op, jt, jf, k = ins[pcounter]
        pcounter += 1
        if op in (0x30, 0x50, 0xB1):
            at = k + (x if op == 0x50 else 0)
            if at >= len(packet):
                return False
            if op == 0xB1:
                x = (packet[at] & 15) * 4
            else:
                a = packet[at]
        elif op == 0x54:
            a &= k
        elif op == 0x74:
            a >>= k
        elif op == 0x02:
            mem[k] = a
        elif op == 0x87:
            a = x
        elif op == 0x61:
            x = mem[k]
        elif op == 0x0C:
            a += x
        elif op == 0x07:
            x = a
        elif op == 0x15:
            pcounter += jt if a == k else jf
        elif op == 0x06:
            return k != 0
        else:
            raise AssertionError(op)
    raise AssertionError("no return")


class BackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        if NATIVE.exists():
            libpath = pathlib.Path(cls.tmp.name) / "backend.so"
            source = NATIVE.parents[1]
            build = pathlib.Path.cwd()
            # FRR's make check runs pytest from the build tree's tests directory.
            if build.name == "tests":
                build = build.parent
            if not (build / "config.h").is_file():
                build = source
            libdir = build / "lib/.libs"
            subprocess.run(
                [
                    "cc",
                    "-std=gnu11",
                    "-DHAVE_CONFIG_H",
                    "-fms-extensions",
                    *shlex.split(os.environ.get("CPPFLAGS", "")),
                    "-I" + str(build),
                    "-I" + str(build / "lib"),
                    "-I" + str(source),
                    "-I" + str(source / "lib"),
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fPIC",
                    "-shared",
                    str(NATIVE),
                    *shlex.split(os.environ.get("LDFLAGS", "")),
                    "-L" + str(libdir),
                    "-Wl,-rpath," + str(libdir),
                    "-lfrr",
                    "-lm",
                    "-o",
                    str(libpath),
                ],
                check=True,
            )
            cls.lib = C.CDLL(str(libpath))
            cls.lib.zebra_flowspec_compile.argtypes = [
                C.c_char_p,
                C.c_size_t,
                C.c_char_p,
                C.c_size_t,
                C.c_char_p,
                C.POINTER(Plan),
            ]
        else:
            cls.lib = None

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def native(self, nlri, ecom=None):
        if self.lib is None:
            self.skipTest("native compiler is in the integrated archive")
        if ecom is None:
            ecom = action()
        plan = Plan()
        rc = self.lib.zebra_flowspec_compile(
            nlri, len(nlri), ecom, len(ecom), b"0123456789abcdefghij", C.byref(plan)
        )
        if rc:
            raise ValueError("unsupported rule")
        return [
            [s.argv[i].decode() for i in range(s.argc)] for s in plan.spec[: plan.count]
        ]

    def builds(self, nlri, ecom=None):
        if ecom is None:
            ecom = action()
        result = []
        if self.lib is not None:
            result += self.native(nlri, ecom)
        if helper is not None:
            result += helper.build_specs(nlri, ecom, False)
        self.assertTrue(result)
        return result

    def rejects(self, nlri, ecom=None):
        if ecom is None:
            ecom = action()
        if self.lib is not None:
            with self.assertRaises(ValueError):
                self.native(nlri, ecom)
        if helper is not None:
            with self.assertRaises(ValueError):
                helper.build_specs(nlri, ecom, False)

    def test_udp_drop(self):
        for args in self.builds(BASE + pc()):
            self.assertIn("9000", args)
            self.assertIn("DROP", args)
            self.assertIn("bpf", args)

    def test_otypes(self):
        for otype in range(4):
            data = num(3, 6 if otype == 3 else 17) + pc(otype=otype, offset=31)
            args = self.builds(data)
            bytecodes = [a[a.index("--bytecode") + 1] for a in args]
            self.assertEqual(len(set(bytecodes)), 1)

    def test_255_bytes(self):
        for args in self.builds(BASE + pc(b"A" * 255)):
            programs = [args[i + 1] for i, v in enumerate(args) if v == "--bytecode"]
            self.assertEqual(len(programs), 22)
            self.assertTrue(all(int(p.split(",")[0]) <= 64 for p in programs))

    def test_partial_mask(self):
        self.builds(BASE + pc(b"AB", b"\xf0\x0f"))

    def test_empty_mask(self):
        self.rejects(BASE + pc(b"AB", b"\0\0"))

    def test_zero_length(self):
        self.rejects(BASE + pc(b""))

    def test_truncated(self):
        data = BASE + pc()
        for n in range(len(BASE) + 1, len(data)):
            self.rejects(data[:n])

    def test_duplicate(self):
        self.rejects(num(3, 17) + num(3, 17))

    def test_unordered(self):
        self.rejects(num(5, 80, width=2) + num(3, 17))

    def test_bad_prefix(self):
        self.rejects(bytes([1, 33]) + b"12345")

    def test_bad_ptype(self):
        self.rejects(num(3, 17) + bytes([14, 0x22, 0, 0, 1, 88, 255]))

    def test_bad_otype(self):
        self.rejects(num(3, 17) + bytes([14, 0x14, 0, 0, 1, 88, 255]))

    def test_conflict(self):
        self.rejects(num(3, 6) + pc(otype=2))

    def test_port_expansion(self):
        if self.lib is not None:
            self.assertEqual(len(self.native(num(5, 80, width=2))), 2)
        if helper:
            self.assertEqual(
                len(helper.build_specs(num(5, 80, width=2), action(), False)), 2
            )

    def test_protocol_range(self):
        self.builds(num(3, 6, op=0x83) + pc(otype=2))

    def test_unsupported_or(self):
        self.rejects(bytes([3, 1, 6, 0x81, 17]))

    def test_rates(self):
        for subtype in (6, 12):
            for rate in (0, 1, 100, 100000):
                self.builds(BASE + pc(), action(rate, subtype))

    def test_hashlimit_burst_keeps_the_configured_rate(self):
        cases = (
            (9001, 6, 999999, "999999b/second", "999999"),
            (9001, 6, 1000000, "1000000b/second", "1000000"),
            (9001, 6, 1250000, "1250000b/second", None),
            (9002, 12, 10, "10/second", "1"),
        )
        for port, subtype, rate, expected_rate, expected_burst in cases:
            with self.subTest(port=port, rate=rate):
                nlri = bytes.fromhex("01200a140002") + num(3, 17) + num(5, port, width=2) + pc()
                (args,) = self.native(nlri, action(rate, subtype))
                self.assertEqual(args[args.index("--hashlimit-above") + 1], expected_rate)
                if expected_burst is None:
                    self.assertNotIn("--hashlimit-burst", args)
                else:
                    self.assertEqual(args[args.index("--hashlimit-burst") + 1], expected_burst)

    def test_invalid_pps(self):
        for rate in (0.5, 1.5, 16777218, float("inf"), float("nan"), -1):
            self.rejects(BASE + pc(), action(rate, 12))

    def test_missing_action(self):
        self.rejects(BASE + pc(), b"")

    def test_multiple_actions(self):
        self.rejects(BASE + pc(), action() + action(10, 12))

    def test_unknown_action(self):
        self.rejects(BASE + pc(), action() + bytes.fromhex("8007000000000000"))

    def test_tcp_flags(self):
        self.builds(num(3, 6) + num(9, 2))

    def test_fragment(self):
        for flag in (1, 2, 4, 8):
            self.builds(num(12, flag))

    def test_icmp(self):
        self.builds(num(3, 1) + num(7, 8) + num(8, 0))

    def test_dscp_length(self):
        self.builds(num(10, 1000, width=2) + num(11, 32))

    def test_fuzz_bpf_parity(self):
        if helper is None or self.lib is None:
            self.skipTest("requires both archives side by side")
        rng = random.Random(42)
        for _ in range(250):
            n = rng.randrange(1, 256)
            content = rng.randbytes(n)
            mask = rng.randbytes(n)
            if not any(mask):
                mask = b"\xff" + mask[1:]
            otype = rng.randrange(4)
            nlri = num(3, 6 if otype == 3 else 17) + pc(
                content, mask, otype, rng.randrange(65536)
            )
            a = self.native(nlri)[0]
            b = helper.build_spec(nlri, action(), False)
            aa = [a[i + 1] for i, v in enumerate(a) if v == "--bytecode"]
            bb = [b[i + 1] for i, v in enumerate(b) if v == "--bytecode"]
            self.assertEqual(aa, bb)
            self.assertTrue(all(int(code.split(",")[0]) <= 64 for code in aa))

    def test_bpf_packet_semantics(self):
        for otype in range(4):
            proto = 6 if otype == 3 else 17
            ip = bytearray(24)
            ip[0] = 0x46
            transport = bytearray(24 if proto == 6 else 8)
            if proto == 6:
                transport[12] = 0x60
            packet = ip + transport + bytearray(b"Z" * 100)
            base = [0, len(ip), len(ip) + 8, len(ip) + len(transport)][otype]
            pattern = bytes(range(40))
            offset = 7
            packet[base + offset : base + offset + 40] = pattern
            for args in self.builds(
                num(3, proto) + pc(pattern, otype=otype, offset=offset)
            ):
                codes = [args[i + 1] for i, v in enumerate(args) if v == "--bytecode"]
                self.assertTrue(all(eval_bpf(c, packet) for c in codes))
                bad = packet.copy()
                bad[base + offset + 39] ^= 1
                self.assertFalse(all(eval_bpf(c, bad) for c in codes))
                self.assertFalse(
                    all(eval_bpf(c, packet[: base + offset + 39]) for c in codes)
                )

    def test_sparse_mask_chunks(self):
        self.builds(BASE + pc(b"A" * 255, b"\xff" + b"\0" * 253 + b"\xff"))

    def test_redirect_encoding(self):
        ecom = bytes.fromhex("8008fde800000064")
        if self.lib is not None:
            plan = Plan()
            self.assertEqual(
                self.lib.zebra_flowspec_compile(
                    BASE, len(BASE), ecom, len(ecom), b"test", C.byref(plan)
                ),
                0,
            )
            self.assertTrue(plan.redirect)
            self.assertEqual(plan.target, b"65000:100")
        if helper is not None:
            old = helper.vpn
            helper.vpn = lambda target: {"mark": 100, "table": 100}
            try:
                self.assertIn("MARK", helper.build_spec(BASE, ecom, False))
            finally:
                helper.vpn = old

    def test_helper_expansion_rollback(self):
        if helper is None:
            self.skipTest("requires helper archive")
        installed = []
        oldipt = helper.iptables
        oldsave = helper.save_state

        def fake(args, ok=(0,)):
            if args[2] == "-C":
                return 0 if tuple(args[4:]) in installed else 1
            if args[2] == "-I":
                if installed:
                    raise RuntimeError("injected second installation failure")
                installed.append(tuple(args[5:]))
                return 0
            if args[2] == "-D":
                installed.remove(tuple(args[4:]))
                return 0
            raise AssertionError(args)

        helper.iptables = fake
        helper.save_state = lambda: None
        helper.installed_rules.clear()
        try:
            with self.assertRaises(RuntimeError):
                helper.apply(1, num(5, 80, width=2), action())
            self.assertFalse(installed)
            self.assertTrue(helper.installed_rules)
            helper.apply(2, num(5, 80, width=2), b"")
            self.assertFalse(helper.installed_rules)
        finally:
            helper.iptables = oldipt
            helper.save_state = oldsave

    def test_helper_install_replace_withdraw(self):
        if helper is None:
            self.skipTest("requires helper archive")
        store = set()
        save = helper.save_state
        ipt = helper.iptables

        def fake(args, ok=(0,)):
            table = args[1]
            op = args[2]
            offset = 5 if op == "-I" else 4
            key = (table, tuple(args[offset:]))
            if op == "-C":
                return 0 if key in store else 1
            if op == "-I":
                store.add(key)
                return 0
            if op == "-D":
                store.remove(key)
                return 0
            raise AssertionError(args)

        helper.iptables = fake
        helper.save_state = lambda: None
        helper.installed_rules.clear()
        try:
            nlri = BASE + pc()
            helper.apply(1, nlri, action())
            self.assertEqual(len(store), 1)
            helper.apply(1, nlri, action())
            self.assertEqual(len(store), 1)
            helper.apply(1, nlri, action(100, 12))
            self.assertEqual(len(store), 1)
            helper.apply(2, nlri, b"")
            self.assertEqual(len(store), 0)
        finally:
            helper.iptables = ipt
            helper.save_state = save
            helper.installed_rules.clear()


if __name__ == "__main__":
    unittest.main(verbosity=2)
