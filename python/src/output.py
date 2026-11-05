"""Packet rendering, filtering and statistics shared by CLI and TUI."""
from datetime import datetime, timezone
import os
import sys
import time
from dataclasses import dataclass, field
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

PROTOCOLS = ("TCP", "UDP", "ICMP", "ARP", "other")
_TZ_KEY = object()
_TZ_OBJ = None


def _local_tz():
    global _TZ_KEY, _TZ_OBJ
    raw = os.environ.get("TZ")
    if raw == _TZ_KEY:
        return _TZ_OBJ
    tz = None
    if raw == "":
        tz = timezone.utc
    else:
        spec = "/etc/localtime" if raw is None else raw.removeprefix(":")
        try:
            if spec.startswith("/"):
                with open(spec, "rb") as fh:
                    tz = ZoneInfo.from_file(fh)
            else:
                tz = ZoneInfo(spec)
        except (ZoneInfoNotFoundError, ValueError, OSError):
            pass
    _TZ_KEY, _TZ_OBJ = raw, tz
    return tz


def milliseconds(ts):
    # Multiplication can put an exact millisecond just below its integer boundary.
    ms = round(ts * 1000)
    return ms - 1 if ms / 1000 > ts else ms


@dataclass(slots=True)
class Packet:
    network: str = "other"
    endpoints: tuple[str, str] = ("?", "?")
    hosts: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    protocol: str = ""
    depth: int = 0
    checksums: list[int] = field(default_factory=list)
    layers: list[str] = field(default_factory=list)
    tail: str = ""
    application: str = ""
    error: tuple[str, str] | None = None

    def layer(self, name, value):
        self.layers.append(f"{'  ' * self.depth}[{name}]  {value}")
        if name not in ("Quoted", "Wire"):
            self.depth += 1

    def matches(self, opts):
        if opts.proto and opts.proto.upper() != self.protocol:
            return False
        if opts.host and opts.host not in self.hosts:
            return False
        if opts.port is not None:
            return opts.port in self.ports
        return not opts.iface or 22 not in self.ports

    def summary(self, ts):
        sec, ms = divmod(milliseconds(ts), 1000)
        tz = _local_tz()
        if tz is not None:
            dt = datetime.fromtimestamp(sec, tz)
            clock = f"{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"
        else:
            t = time.localtime(sec)
            clock = f"{t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}"
        src, dst = self.endpoints
        return f"{clock}.{ms:03d}  {self.network:<5} {src} → {dst}   {self.tail}"

    def report_error(self):
        if self.error:
            print(f"[ERROR] {self.error[0]}: {self.error[1]}", file=sys.stderr)


class Stats:
    def __init__(self):
        self.counts = [0] * len(PROTOCOLS)

    def add(self, packet):
        self.counts[PROTOCOLS.index(packet.protocol or "other")] += 1

    @property
    def captured(self):
        return sum(self.counts)

    def line(self):
        body = "  ".join(f"{name} {n}" for name, n in zip(PROTOCOLS, self.counts))
        return f"captured {self.captured}  |  {body}"
