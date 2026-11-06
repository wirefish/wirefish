#!/usr/bin/env python3
"""macOS·Linux 수신 전용 캡처·pcap·CLI. 무인자는 OS 무관 자체 점검."""
import argparse, os, signal, socket, struct, sys, time
from contextlib import ExitStack, closing
import output
from parse import esc, parse
class PcapWriter:
    def __init__(self, path):
        self.f = open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600))
        try:
            self.f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        except OSError:
            self.f.close()
            raise
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid and gid and hasattr(os, "fchown") and os.geteuid() == 0:
            try:
                os.fchown(self.f.fileno(), int(uid), int(gid))
            except (OSError, ValueError):
                pass
    def write(self, ts, raw):
        self.f.write(struct.pack("<IIII", int(ts), int(ts % 1 * 1_000_000), len(raw), len(raw)))
        self.f.write(raw)
    def close(self):
        self.f.close()
def open_socket(iface):
    if sys.platform == "darwin":
        from bpf import BPF
        return BPF(iface)
    if not sys.platform.startswith("linux"):
        raise OSError("실시간 캡처는 macOS와 Linux에서만 지원합니다")
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))  # ETH_P_ALL
    try:
        s.bind((iface, 0))
    except OSError:
        s.close()
        raise
    return s
def read_frame(sock):
    if hasattr(type(sock), "read_frame"):
        return sock.read_frame()
    frame, _ = sock.recvfrom(65535)
    return time.time(), frame
def sniff(sock):
    while True:
        try:
            yield read_frame(sock)
        except InterruptedError:                    # EINTR — 시그널로 깨면 재시도
            continue


def options(argv=None):
    ap = argparse.ArgumentParser(description="패킷 캡처·계층별 분석 (macOS · Linux)")
    ap.add_argument("mode", nargs="?", choices=["tui"], help="3-패널 탐색기")
    source = ap.add_mutually_exclusive_group()
    source.add_argument("-i", dest="iface", help="캡처할 인터페이스")
    source.add_argument("-r", dest="read_pcap", help="TUI에서 열 pcap 파일")
    source.add_argument("--demo", action="store_true", help="TUI 샘플 프레임")
    ap.add_argument("--selfcheck", action="store_true", help="비대화형 자체 점검")
    ap.add_argument("-c", dest="count", type=int, help="필터를 통과한 패킷 N개만 캡처")
    ap.add_argument("-p", dest="proto", choices=("tcp", "udp", "icmp", "arp"))
    ap.add_argument("--host", help="IPv4 src/dst 또는 ARP spa/tpa")
    ap.add_argument("--port", type=int, help="TCP/UDP sport/dport")
    ap.add_argument("-v", dest="verbose", action="store_true", help="계층별 상세 출력")
    ap.add_argument("-w", dest="pcap", help="필터를 통과한 패킷을 새 pcap 파일에 저장")
    opts = ap.parse_args(argv)
    if (opts.read_pcap or opts.demo) and not opts.mode:
        ap.error("-r 및 --demo 옵션은 tui 모드에서 사용합니다")
    if opts.port is not None and not 0 <= opts.port <= 65535:
        ap.error("--port 값은 0~65535 범위여야 합니다")
    if opts.count is not None and opts.count <= 0:
        sys.exit("-c 값은 1 이상이어야 합니다")
    return opts


def main():
    opts = options()
    if opts.selfcheck or (not opts.mode and not opts.iface):
        import selfcheck
        selfcheck.run()
        if not opts.mode:
            return
    if opts.mode:
        import tui
        return tui.run_selfcheck() if opts.selfcheck else tui.run(opts)
    signal.signal(signal.SIGINT, signal.default_int_handler)  # 비대화형 백그라운드 실행 시 SIG_IGN 복원
    stats = output.Stats()
    try:
        with ExitStack() as stack:
            writer = stack.enter_context(closing(PcapWriter(opts.pcap))) if opts.pcap else None
            sock = stack.enter_context(closing(open_socket(opts.iface)))
            if opts.port is None:
                print("22번 포트(SSH)는 기본 제외됩니다. --port 로 지정하면 해제됩니다.", file=sys.stderr)
            try:
                for ts, raw in sniff(sock):
                    pkt = parse(raw, detail=opts.verbose)
                    if not pkt.matches(opts):
                        continue
                    print("\n".join(pkt.layers) if opts.verbose else pkt.summary(ts))
                    pkt.report_error()
                    if writer:
                        writer.write(ts, raw)
                    stats.add(pkt)
                    if opts.count and stats.captured >= opts.count:
                        break
            except KeyboardInterrupt:
                pass
    except OSError as e:
        sys.exit(f"캡처 실패 (인터페이스·권한·파일 확인): {esc(str(e))}")
    print(stats.line())

if __name__ == "__main__":
    main()
