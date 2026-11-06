"""Regression checks for parser, capture CLI, BPF adapter, and TUI."""
import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import time
import unittest
from collections import Counter
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import benchmark
import report
import bpf
import capture
import output
import selfcheck
import tui
from fixtures import arp, dns, dns_packet, dns_rr, eth, ip4, tcp, udp, DNS_QUERY, TCP_SYN, TRUNCATED
from parse import parse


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
        for label in (b"\xc0\x0c", b"\xc0\xff", b"\x07exam", (b"\x3f" + b"a" * 63) * 4 + b"\0"):
            self.assertEqual(parse(ip4(17, udp(dns(label, tail=b"")))).error, ("dns", "bad question name"))
        self.assertIn("qtype=None", parse(ip4(17, udp(dns(b"", qd=0, tail=b"")))).application)
        self.assertIn(r"a\xffb", parse(ip4(17, udp(dns(b"\x03a\xffb\0")))).application)
        ptr = dns(b"\xc0\x12") + dns()[12:]
        self.assertIn("example.com", parse(ip4(17, udp(ptr))).application)
        self.assertEqual(parse(DNS_QUERY, detail=True).layers[-1].strip(), "[Wire]  hex=" + dns().hex())

    def test_reference_outputs_and_prefix_parity(self):
        filters = [
            SimpleNamespace(iface="test0", proto=proto, host=host, port=port)
            for proto, host, port in ((None, None, None), ("udp", None, 53), (None, "8.8.8.8", 33434), ("tcp", None, 80))
        ]
        brief_stats, full_stats = output.Stats(), output.Stats()
        ref_path = Path(__file__).resolve().parents[2] / "fixtures/reference-output.txt"
        rows = ref_path.read_text().rstrip("\n").split("\n\n")
        for (ts, frame), row in zip(selfcheck.frames(), rows, strict=True):
            expected, layers = row.split("\n", 1)
            self.assertEqual(parse(frame).summary(ts).split("  ", 1)[1], expected)
            self.assertEqual("\n".join(parse(frame, detail=True).layers), layers)
            for size in range(len(frame) + 1):
                raw = frame[:size]
                brief, full = parse(raw), parse(raw, detail=True)
                self.assertFalse(brief.layers)
                self.assertTrue(full.layers)
                self.assertEqual(brief.error, full.error)
                self.assertEqual(brief.summary(ts), full.summary(ts))
                self.assertEqual(brief.hosts, full.hosts)
                self.assertEqual(brief.ports, full.ports)
                self.assertEqual(brief.checksums, full.checksums)
                self.assertEqual(brief.protocol, full.protocol)
                for opts in filters:
                    self.assertEqual(brief.matches(opts), full.matches(opts))
                brief_stats.add(brief)
                full_stats.add(full)
        self.assertEqual(brief_stats.line(), full_stats.line())

    def test_dns_response_bounds(self):
        for records, expected in (
            ([dns_rr(5, body=b"\xc0\x0c"), dns_rr()], ["1.2.3.4"]),
            ([dns_rr(28, body=b"\0" * 16), dns_rr(cls=3)], []),
            ([], []),
        ):
            p = parse(dns_packet(records))
            self.assertIsNone(p.error)
            self.assertTrue(p.application.endswith("answers=" + (",".join(expected) or "-")), p.application)
        for record in (
            dns_rr(size=3, body=b"abc"),
            dns_rr(size=5),
            dns_rr()[:5],
            dns_rr(name=b"\xc0\xff"),
            dns_rr(name=b"\xc0\x1d"),  # points to start of answer section (self loop)
        ):
            self.assertIsNotNone(parse(dns_packet([record])).error, record)
        question = dns()[12:]
        p = parse(dns_packet([dns_rr()], question * 2, qd=2))
        self.assertIsNone(p.error)
        self.assertTrue(p.application.endswith("answers=1.2.3.4"))
        self.assertIsNotNone(parse(dns_packet([], question[:-1], qd=1)).error)

    def test_capture_cli_pcap_and_error_cleanup(self):
        def run_cli(args, sock):
            out, err, code = io.StringIO(), io.StringIO(), 0
            with patch("sys.argv", ["capture.py", "-i", "test0", *args]), \
                 patch("capture.open_socket", return_value=sock), \
                 contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    capture.main()
                except SystemExit as exc:
                    code = 1
                    self.assertIsInstance(exc.code, str)
                    self.assertEqual(len(exc.code.splitlines()), 1)
            sock.close.assert_called_once()
            if "malformed=ipv4" in out.getvalue():
                self.assertEqual(err.getvalue().count("[ERROR] ipv4: truncated\n"), 1)
            return code, out.getvalue()

        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "test.pcap")
            sock = Mock()
            frames = [ip4(6, tcp(sport=22)), TRUNCATED, TCP_SYN]
            sock.recvfrom.side_effect = [InterruptedError(), *((f, None) for f in frames)]
            code, out = run_cli(["-c", "2", "-w", path], sock)
            self.assertEqual(code, 0)
            self.assertEqual(len(out.splitlines()), 3)
            self.assertIn("captured 2", out)
            self.assertIn("malformed=ipv4", out)
            self.assertNotIn("truncated", out)
            data = Path(path).read_bytes()
            self.assertEqual(struct.unpack("<IHHiIII", data[:24]), (0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            offset = 24
            for frame in frames[1:]:
                _, usec, size, original = struct.unpack_from("<IIII", data, offset)
                self.assertTrue(0 <= usec < 1_000_000)
                self.assertEqual((size, original), (len(frame), len(frame)))
                self.assertEqual(data[offset + 16:offset + 16 + size], frame)
                offset += 16 + size
            self.assertEqual(offset, len(data))

        for failure, expected in ((KeyboardInterrupt(), 0), (OSError("receive failed"), 1)):
            sock = Mock()
            sock.recvfrom.side_effect = failure
            code, out = run_cli([], sock)
            self.assertEqual(code, expected)
            if not expected:
                self.assertIn("captured 0", out)

        writer, sock = Mock(), Mock()
        sock.recvfrom.return_value = (TCP_SYN, None)
        writer.write.side_effect = OSError("disk full\nmessage")
        with patch("capture.PcapWriter", return_value=writer):
            self.assertEqual(run_cli(["-w", "unused"], sock)[0], 1)
        writer.close.assert_called_once()

        for bad_c in ("0", "-1"):
            with patch("sys.argv", ["capture.py", "-i", "test0", "-c", bad_c]):
                with self.assertRaises(SystemExit) as ctx:
                    capture.main()
                self.assertIsInstance(ctx.exception.code, str)
                self.assertEqual(len(ctx.exception.code.splitlines()), 1)

        writer = Mock()
        with patch("sys.argv", ["capture.py", "-i", "bad0", "-w", "unused"]), \
             patch("capture.PcapWriter", return_value=writer), \
             patch("capture.open_socket", side_effect=OSError("open failed")):
            with self.assertRaises(SystemExit) as ctx:
                capture.main()
            self.assertIsInstance(ctx.exception.code, str)
            self.assertEqual(len(ctx.exception.code.splitlines()), 1)
        writer.close.assert_called_once()

        sock = Mock()
        sock.bind.side_effect = OSError("bad interface")
        with patch("capture.sys.platform", "linux"), \
             patch("capture.socket.AF_PACKET", 17, create=True), \
             patch("capture.socket.socket", return_value=sock):
            with self.assertRaises(OSError):
                capture.open_socket("bad0")
        sock.close.assert_called_once()

        fh = Mock()
        fh.write.side_effect = OSError("header write failed")
        with patch("builtins.open", return_value=fh):
            with self.assertRaises(OSError):
                capture.PcapWriter("unused")
        fh.close.assert_called_once()

    def test_bpf_records_and_adapter(self):
        header = bpf.HEADER.pack(1, 250000, 3, 3, 18)
        record = header + b"abc"
        batch = record + bytes(3) + record
        self.assertEqual(list(bpf.records(batch)), [(1.25, b"abc")] * 2)
        for invalid in (header[:-1], record[:-1], bpf.HEADER.pack(1, 0, 3, 4, 18) + b"abc"):
            with self.assertRaises(OSError):
                list(bpf.records(invalid))
        with patch("capture.sys.platform", "darwin"), \
             patch("bpf.device", return_value=41), \
             patch("bpf.fcntl.ioctl", side_effect=[0, 0, struct.pack("=I", 1), 0, struct.pack("=I", 4096)]), \
             patch("bpf.os.close") as close, \
             patch("bpf.select.select", return_value=([41], [], [])), \
             patch("bpf.os.read", return_value=batch) as read:
            adapter = capture.open_socket("en0")
            self.assertEqual(capture.read_frame(adapter), (1.25, b"abc"))
            self.assertEqual(capture.read_frame(adapter), (1.25, b"abc"))
            read.assert_called_once_with(41, 4096)
            adapter.close()
            close.assert_called_once_with(41)

    def test_tui_bar_colors(self):
        with patch.object(tui, "curses") as terminal:
            for count, background in [(8, terminal.COLOR_CYAN), (256, 24), (1 << 24, 0x1679A7)]:
                terminal.COLORS = count
                tui._init_colors()
                self.assertIn(background, [call.args[2] for call in terminal.init_pair.call_args_list])
                terminal.reset_mock()

    def test_tui_pcap_variants(self):
        samples = selfcheck.frames()
        with tempfile.TemporaryDirectory() as td:
            pcap_path = os.path.join(td, "demo.pcap")
            with closing(capture.PcapWriter(pcap_path)) as writer:
                for ts, raw in samples:
                    writer.write(ts, raw)
            self.assertEqual([r for _, r in tui.read_pcap(pcap_path)], [r for _, r in samples])
            be_path, raw0 = os.path.join(td, "be_ns.pcap"), samples[0][1]
            with open(be_path, "wb") as fh:
                fh.write(b"\xa1\xb2\x3c\x4d" + struct.pack(">HHiIII", 2, 4, 0, 0, 65535, 1))
                fh.write(struct.pack(">IIII", 100, 500_000_000, len(raw0), len(raw0)) + raw0)
            be_loaded = tui.read_pcap(be_path)
            self.assertEqual(len(be_loaded), 1)
            self.assertAlmostEqual(be_loaded[0][0], 100.5, places=6)
            self.assertEqual(be_loaded[0][1], raw0)
            for name, data in (
                ("bad_time.pcap", struct.pack("<IHHiIII4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1, 0, 1_000_000, 0, 0)),
                ("bad_magic.pcap", b"\x0a\x0d\x0d\x0a" + b"\x00" * 20),
                ("bad_link.pcap", struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 113)),
                ("trunc_rec.pcap", struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
                 + struct.pack("<IIII", 1, 0, 20, 20) + b"\x00" * 5),
            ):
                bad_p = os.path.join(td, name)
                Path(bad_p).write_bytes(data)
                with self.subTest(name=name), self.assertRaises(ValueError):
                    tui.read_pcap(bad_p)

    def test_tui_state_navigation_and_live_capture(self):
        opts = SimpleNamespace(iface="test0", proto=None, host=None, port=None, count=None)
        samples = selfcheck.frames()
        st = tui.TuiState("DEMO", "sample frames", opts)
        for ts, raw in samples:
            pkt = parse(raw)
            if pkt.matches(opts):
                st.add_packet(ts, raw, pkt)
        self.assertEqual(st.stats.captured, len(samples))
        self.assertTrue({"ARP", "DNS", "TCP", "HTTP", "TLS", "ICMP", "ERR"} <= {r.proto for r in st.records})
        dns_rec = next(r for r in st.records if r.proto == "DNS" and "93.184.216.34" in r.summary)
        st.set_search("[Wire]")
        self.assertFalse(st.filtered)
        self.assertTrue(all(r.details is None for r in st.records))
        st.set_search("")
        d_lines = tui.detail_lines(dns_rec)
        self.assertIs(tui.detail_lines(dns_rec), d_lines)
        self.assertEqual(sum(r.details is not None for r in st.records), 1)
        self.assertTrue(any("[DNS]" in t for _, t in d_lines))
        self.assertTrue(any("[Wire]" in t for _, t in d_lines))
        h16, h8 = tui.hexdump_lines(dns_rec.raw, 16), tui.hexdump_lines(dns_rec.raw, 8)
        self.assertTrue(h16[0].startswith("0000  ") and "|" in h16[0])
        self.assertGreaterEqual(len(h8), len(h16))
        err_rec = next(r for r in st.records if r.proto == "ERR")
        self.assertTrue(any(s == "err" and "[ERROR]" in t for s, t in tui.detail_lines(err_rec)))
        st.set_search("33434")
        self.assertEqual(len(st.filtered), 1)
        self.assertEqual(st.filtered[0].proto, "ICMP")
        matched_no = st.filtered[0].no
        st.set_search("")
        self.assertEqual(len(st.filtered), len(samples))
        self.assertEqual(st.current().no, matched_no)
        limits = (len(st.filtered) - 1, 6, 6)
        st.navigate(0, limits, 5, edge=False)
        self.assertEqual(st.at[0], 0)
        st.focus = 1
        st.navigate(2, limits, 5)
        self.assertEqual((st.focus, st.at[1]), (1, 2))
        st.focus = 0
        st.navigate(3, limits, 5)
        self.assertEqual(st.at, [3, 0, 0])
        st.navigate(0, limits, 5, edge=True)
        self.assertEqual(st.at[0], len(samples) - 1)
        q_opts = SimpleNamespace(iface="test0", proto=None, host="8.8.8.8", port=33434, count=None)
        self.assertEqual(len([r for _, r in samples if parse(r).matches(q_opts)]), 1)

        class _FakeSock:
            def __init__(self, frames):
                self._it = iter(frames)

            def settimeout(self, _t):
                pass

            def recvfrom(self, _n):
                try:
                    return next(self._it), None
                except StopIteration:
                    raise TimeoutError()

        live = tui.LiveCapture(
            _FakeSock([r for _, r in samples[:5]]),
            SimpleNamespace(iface="test0", proto=None, host=None, port=None, count=3),
        )
        live.start()
        deadline = time.time() + 2.0
        while not live.done and time.time() < deadline:
            time.sleep(0.02)
        live.stop()
        self.assertTrue(live.done and live.error is None)
        self.assertEqual(live.queue.qsize(), 3)

        ssh_frame = bytearray(samples[4][1])
        struct.pack_into("!H", ssh_frame, 36, 22)
        ssh_pkt = parse(ssh_frame)
        self.assertFalse(ssh_pkt.matches(opts))
        opts.iface = None
        self.assertTrue(ssh_pkt.matches(opts))
        self.assertEqual(tui._disp_width("a한b"), 4)
        self.assertEqual(tui._clip_cols("a한b", 2), "a")
        self.assertEqual(tui._disp_width(tui._pad_cols("한글", 5)), 5)

        with tempfile.TemporaryDirectory() as td:
            live_pcap = os.path.join(td, "live300.pcap")
            with closing(capture.PcapWriter(live_pcap)) as w:
                live300 = tui.LiveCapture(
                    _FakeSock([samples[4][1]] * 300),
                    SimpleNamespace(iface="test0", proto=None, host=None, port=None, count=300),
                    writer=w,
                )
                live300.start()
                deadline = time.time() + 2.0
                while not live300.done and time.time() < deadline:
                    time.sleep(0.01)
                live300.stop()
                st300 = tui.TuiState("LIVE", "fake0", opts)
                live300.drain_to(st300, limit=256)
                live300.drain_to(st300)
            self.assertEqual(st300.stats.captured, 300)
            self.assertEqual(len(tui.read_pcap(live_pcap)), 300)

    def test_pcap_input_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            src, link = Path(folder) / "in.pcap", Path(folder) / "link.pcap"
            writer = capture.PcapWriter(src)
            writer.write(0, TCP_SYN)
            writer.close()
            self.assertEqual(src.stat().st_mode & 0o077, 0)
            link.symlink_to(src)
            before = src.read_bytes()
            for path in (src, link):
                with self.assertRaises(FileExistsError):
                    capture.PcapWriter(path)
                self.assertEqual(src.read_bytes(), before)
            link.unlink()
            os.link(src, link)
            data = src.read_bytes()
            for path in (src, link):
                with self.assertRaisesRegex(SystemExit, "다른 파일"):
                    tui.main(["-r", str(src), "-w", str(path)])
                self.assertEqual(src.read_bytes(), data)
            with patch("curses.wrapper") as wrapper, patch("builtins.print"):
                tui.main(["-r", str(src), "-p", "tcp"])
                state = wrapper.call_args.args[1]
                self.assertEqual(state.current().summary, parse(TCP_SYN).summary(0))
                self.assertIsNone(state.current().details)

    def test_summary_millisecond_boundaries(self):
        packet = parse(TCP_SYN)
        for ts, ms in [(1084443429.324, "324"), (1084443429.323999, "323"), (0.999999, "999")]:
            self.assertEqual(packet.summary(ts).split()[0][-3:], ms)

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

    def test_benchmark_rejects_power_change(self):
        with (
            patch.object(sys, "argv", ["benchmark.py", "--demo-only", "--tz", "UTC"]),
            patch.object(benchmark, "build"),
            patch.object(benchmark, "subprocess", Mock(check_output=Mock(return_value="test"))),
            patch.object(time, "tzset"),
            patch.object(benchmark, "compare"),
            patch.object(benchmark, "power_source", side_effect=["AC", "Battery"]),
            patch.dict(os.environ),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(SystemExit, "Power source changed"),
        ):
            benchmark.main()

    def test_benchmark_restarts_short_runs(self):
        args = SimpleNamespace(frames=1, min_ms=1, warmup_ms=1, pairs=2, latency_frames=10)
        valid = "metrics 1000000 900000 1 2 1000 1 5 6 7"
        short = "metrics 999999 900000 1 2 1000 1 5 6 7"
        # Discard the first pair even when the second implementation misses by only 1 ns.
        replies = ["1 passed", valid, short] + [valid] * 12
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(benchmark, "run", side_effect=replies),
            patch.object(benchmark, "calibrate_rounds", return_value=1),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            result = benchmark.compare(["rust"], [(0, TCP_SYN)], Path(tmp), args)
            path = Path(tmp) / "run.json"
            path.write_text(json.dumps({"pairs": 2, "min_ms": 1, "workloads": {"demo": result}}))
            with contextlib.redirect_stdout(io.StringIO()):
                report.report(path)
                altered = json.loads(path.read_text())
                altered["workloads"]["demo"]["stats"]["parse"]["median_fps"]["rust"] += 1
                path.write_text(json.dumps(altered))
                with self.assertRaisesRegex(SystemExit, "disagree"):
                    report.report(path)
        self.assertEqual(result["restarts"], 1)
        self.assertEqual(result["measured_frames"], {"parse": 2, "summary": 1, "verbose": 1})
        self.assertEqual(result["stats"]["parse"]["median_fps"], {"python": 2000, "rust": 2000})

    def test_benchmark_corpora_and_balance(self):
        self.assertEqual(benchmark.median_ci95(range(1, 13)), [3, 10])
        self.assertEqual(benchmark.median_ci95(range(6)), [0, 5])
        self.assertIsNone(benchmark.median_ci95(range(4)))
        all_corpora = dict(benchmark.corpora([]))
        self.assertEqual(list(all_corpora), ["demo", "udp-64", "udp-512", "udp-1500", "dns", "truncated"])
        for name, samples in all_corpora.items():
            ts_values = [ts for ts, _ in samples]
            self.assertEqual(ts_values, sorted(ts_values), name)
            self.assertGreater(len(set(ts_values)), 1, f"{name} must not use constant timestamp")
        answers = Counter()
        for _, raw in all_corpora["dns"]:
            packet = parse(raw)
            self.assertIsNone(packet.error)
            records = packet.application.split("answers=")[1]
            answers[0 if records == "-" else len(records.split(","))] += 1
        self.assertEqual(answers, {0: 64, 1: 28, 2: 12, 3: 12, 4: 12})
        trunc_layers = Counter(parse(raw).error[0] for _, raw in all_corpora["truncated"])
        self.assertEqual(set(trunc_layers), {"eth", "arp", "ipv4", "tcp", "udp", "icmp", "dns"})
        self.assertEqual(len(set(trunc_layers.values())), 1)
        for pos in range(3):
            self.assertEqual(Counter(order[pos] for order in benchmark.MODE_ORDERS),
                             {"parse": 2, "summary": 2, "verbose": 2})


if __name__ == "__main__":
    unittest.main()
