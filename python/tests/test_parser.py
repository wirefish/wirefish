"""Regression checks for data outside the shared demo corpus."""
import os
import struct
import sys
import tempfile
import time
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

import capture
import output
import tui
from parse import parse
from fixtures import arp, dns, eth, ip4, tcp, udp, DNS_QUERY, TCP_SYN


class PacketTests(unittest.TestCase):
    def test_bounds(self):
        cases = {
            "arp": [arp(htype=6), arp(ptype=0x86DD), arp(cut=1)],
            "ipv4": [ip4(1, b"", ihl=4), ip4(1, b"", ihl=6), ip4(1, b"", tlen=8), ip4(1, b"", tlen=999)],
            "tcp": [ip4(6, tcp(off=4)), ip4(6, tcp(off=8))],
            "udp": [ip4(17, udp(b"", ulen=4)), ip4(17, udp(b"xx", ulen=99))],
            "icmp": [ip4(1, b"\x08\x00")],
        }
        for key, frames in cases.items():
            for raw in frames:
                with self.subTest(key=key, raw=raw):
                    packet = parse(raw, detail=True)
                    self.assertEqual(packet.error[0], key)
                    self.assertEqual(packet.layers[-1].strip(), "[Malformed]  " + key)
                    self.assertEqual(parse(raw).error, packet.error)

    def test_fragment_and_padding(self):
        for raw in (ip4(6, tcp(), flags=1), ip4(6, tcp(), frag=185)):
            self.assertEqual(parse(raw).ports, [])
            self.assertTrue(parse(raw).tail.startswith("frag "))
        quoted = ip4(17, udp(b"x"), frag=10)[14:42]
        packet = parse(ip4(1, struct.pack("!BBHI", 11, 0, 0, 0) + quoted))
        self.assertEqual(len(packet.hosts), 4)
        self.assertFalse(packet.ports)
        self.assertTrue(parse(ip4(1, b"\x08\0\0\0\0\1", pad=bytes(18))).tail.endswith("hex=0001"))
        self.assertIn("type=0x86dd", parse(eth(0x86DD, bytes(60))).tail)

    def test_applications(self):
        self.assertFalse(parse(ip4(6, tcp(dport=53, body=dns()))).application)
        self.assertEqual(parse(ip4(6, tcp(sport=443, body=b"GET /a\rHTTP\0\n"))).application,
                         r"HTTP GET /a\rHTTP\x00")
        self.assertEqual(parse(ip4(6, tcp(sport=80, dport=443, body=b"x"))).application, "TLS encrypted")
        self.assertIn("ack=7654321", parse(ip4(6, tcp(ack=7654321)), detail=True).layers[-1])
        self.assertIn("hex=" + bytes(range(16)).hex(), parse(ip4(6, tcp(dport=123, body=bytes(range(20))))).tail)

    def test_dns_names(self):
        for label in (b"\xc0\x0c", b"\xc0\xff", b"\x07exam", (b"\x3f" + b"a"*63)*4 + b"\0"):
            self.assertEqual(parse(ip4(17, udp(dns(label, tail=b"")))).error, ("dns", "bad question name"))
        self.assertIn("qtype=None", parse(ip4(17, udp(dns(b"", qd=0, tail=b"")))).application)
        self.assertIn(r"a\xffb", parse(ip4(17, udp(dns(b"\x03a\xffb\0")))).application)
        ptr = dns(b"\xc0\x12") + dns()[12:]
        self.assertIn("example.com", parse(ip4(17, udp(ptr))).application)
        self.assertEqual(parse(DNS_QUERY, detail=True).layers[-1].strip(), "[Wire]  hex=" + dns().hex())

    def test_pcap_input_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            src, link = Path(folder)/"in.pcap", Path(folder)/"link.pcap"
            writer = capture.PcapWriter(src)
            writer.write(0, TCP_SYN)
            writer.close()
            os.link(src, link)
            data = src.read_bytes()
            for path in (src, link):
                with self.assertRaisesRegex(SystemExit, "다른 파일"):
                    tui.main(["-r", str(src), "-w", str(path)])
                self.assertEqual(src.read_bytes(), data)
            with patch("curses.wrapper") as wrapper, patch("builtins.print"):
                tui.main(["-r", str(src), "-p", "tcp"])
                state = wrapper.call_args.args[0].__self__.state
                self.assertEqual(state.current().summary, parse(TCP_SYN).summary(0))
                self.assertIsNone(state.current().details)

    def test_summary_timezone_parity(self):
        prev_tz = os.environ.get("TZ")
        pkt = parse(TCP_SYN)
        try:
            for tz in (None, "", "UTC0", "UTC", "Asia/Seoul", "America/New_York", "EST5EDT"):
                if tz is None:
                    os.environ.pop("TZ", None)
                else:
                    os.environ["TZ"] = tz
                if hasattr(time, "tzset"):
                    time.tzset()
                for sec in (0, 1_700_000_000, 1_715_000_000, 1_730_000_000):
                    got = pkt.summary(sec + 0.085).split()[0]
                    exp = time.strftime("%H:%M:%S", time.localtime(sec)) + ".085"
                    self.assertEqual(got, exp, f"TZ={tz!r} sec={sec}")
                if tz in ("UTC", "Asia/Seoul", "America/New_York"):
                    self.assertIsNotNone(output._local_tz())
        finally:
            if prev_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = prev_tz
            if hasattr(time, "tzset"):
                time.tzset()

    def test_benchmark_corpora_and_balance(self):
        scripts_dir = str(Path(__file__).resolve().parents[2] / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import benchmark

        all_corpora = dict(benchmark.corpora([]))
        self.assertEqual(list(all_corpora), ["demo", "udp-64", "udp-512", "udp-1500", "dns", "truncated"])
        for name, samples in all_corpora.items():
            ts_values = [ts for ts, _ in samples]
            self.assertEqual(ts_values, sorted(ts_values), name)
            self.assertGreater(len(set(ts_values)), 1, f"{name} must not use constant timestamp")
        self.assertGreaterEqual(len(all_corpora["dns"]), 64)
        self.assertTrue(all(parse(raw).error is None for _, raw in all_corpora["dns"]))
        trunc_layers = Counter(parse(raw).error[0] for _, raw in all_corpora["truncated"])
        self.assertEqual(set(trunc_layers), {"eth", "arp", "ipv4", "tcp", "udp", "icmp", "dns"})
        self.assertEqual(len(set(trunc_layers.values())), 1)
        for pos in range(3):
            self.assertEqual(Counter(order[pos] for order in benchmark.MODE_ORDERS),
                             {"parse": 2, "summary": 2, "verbose": 2})


if __name__ == "__main__":
    unittest.main()
