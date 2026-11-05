"""Shared CLI and TUI demo corpus."""
from pathlib import Path
from parse import parse


def frames():
    rows = (Path(__file__).resolve().parents[2] / "fixtures/demo.hex").read_text().splitlines()
    return [((1_700_000_000_000 + i * 85) / 1000, bytes.fromhex(row))
            for i, row in enumerate(rows)]


def run():
    samples = frames()
    expected = (
        "request", "reply", "example.com", "93.184.216.34,93.184.216.35",
        "SYN", "SYN,ACK", "GET /index", "200 OK", "encrypted",
        "id=0x0042", "seq=1", "33434", "33435", "malformed=ipv4",
    )
    for (_, frame), needle in zip(samples, expected, strict=True):
        packet = parse(frame, detail=True)
        if needle not in packet.tail:
            raise SystemExit(f"자체 점검 실패: {packet.tail}")
        for end in range(len(frame)):
            parse(frame[:end], detail=True)
    dns = bytearray(samples[2][1])
    dns[54:56] = b"\xc0\x0c"
    if parse(dns).error != ("dns", "bad question name"):
        raise SystemExit("DNS pointer loop")
    print("wirefish 자체 점검 통과")


if __name__ == "__main__":
    run()
