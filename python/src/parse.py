"""Decode Ethernet frames using bounded views and a single Packet."""
import socket
import struct
from output import Packet


class Fault(Exception):
    """The current layer failed. Earlier layers are still valid."""


def esc(s):
    return s.encode("unicode_escape").decode("ascii")


def word(d, i):
    return struct.unpack_from("!H", d, i)[0]


def ip(d, i):
    return socket.inet_ntoa(d[i:i + 4])


def name(d, i, section):
    labels, seen, resume, length = [], set(), None, 1
    while i < len(d):
        n = d[i]
        i += 1
        if n == 0:
            return ".".join(labels) or ".", resume or i
        if n <= 63:
            length += n + 1
            if length > 255 or i + n > len(d):
                break
            labels.append(esc(str(d[i:i + n], "latin-1")))
            i += n
        elif n >= 192 and i < len(d):
            resume = resume or i + 1
            i = ((n & 63) << 8) | d[i]
            if i in seen:
                break
            seen.add(i)
        else:
            break
    raise Fault("dns", f"bad {section} name")


def dns(d):
    if len(d) < 12:
        raise Fault("dns", "truncated header")
    ident, flags, qd, an = struct.unpack_from("!4H", d)
    i, question, typ = 12, ".", None
    for n in range(qd):
        q, i = name(d, i, "question")
        if i + 4 > len(d):
            raise Fault("dns", "truncated question")
        if n == 0:
            question, typ = q, word(d, i)
        i += 4
    answers = []
    for _ in range(an):
        _, i = name(d, i, "answer")
        if i + 10 > len(d):
            raise Fault("dns", "truncated answer header")
        kind, cls, size = struct.unpack_from("!HH4xH", d, i)
        i += 10
        if i + size > len(d):
            raise Fault("dns", "truncated answer data")
        if kind == cls == 1:
            if size != 4:
                raise Fault("dns", "bad A record length")
            answers.append(ip(d, i))
        i += size
    return (f"id=0x{ident:04x}  flags=0x{flags:04x}  qd={qd}  {question}  "
            f"qtype={typ}  answers={','.join(answers) or '-'}"), i


def icmp(p, d, detail):
    if len(d) < 4:
        raise Fault("icmp", "truncated")
    kind, code, checksum = struct.unpack_from("!BBH", d)
    p.protocol = "ICMP"
    p.checksums.append(checksum)
    p.tail = f"ICMP  type={kind}"
    rest = d[4:]
    if detail:
        info = f"type={kind}  code={code}  csum=0x{checksum:04x}"
    if kind in (0, 8) and len(d) >= 8:
        ident, seq = struct.unpack_from("!HH", d, 4)
        p.tail += f"  id=0x{ident:04x} seq={seq}"
        if detail:
            info += f"  id=0x{ident:04x}  seq={seq}"
        rest = d[8:]
    if detail:
        p.layer("ICMP", info)
    if kind not in (3, 11) or len(d) < 28:
        return rest
    q = d[8:]
    off = (q[0] & 15) * 4
    if q[0] >> 4 != 4 or not 20 <= off <= len(q):
        return rest
    src, dst = ip(q, 12), ip(q, 16)
    p.hosts.extend((src, dst))
    p.tail += f"  orig={src}→{dst}"
    if detail:
        info = f"{src} → {dst}   ttl={q[8]}  proto={q[9]}  id=0x{word(q, 4):04x}"
    if q[9] in (6, 17) and not word(q, 6) & 8191 and len(q) >= off + 4:
        s, t = struct.unpack_from("!HH", q, off)
        p.ports.extend((s, t))
        p.tail += f":{t}"
        if detail:
            info += f"  {s} → {t}"
    if detail:
        p.layer("Quoted", info)
    return q


FLAGS = ("FIN", "SYN", "RST", "PSH", "ACK", "URG")


def transport(p, proto, d, detail):
    if proto == 1:
        return icmp(p, d, detail)
    if proto == 6:
        if len(d) < 20:
            raise Fault("tcp", "truncated")
        off = (d[12] >> 4) * 4
        if not 20 <= off <= len(d):
            raise Fault("tcp", "bad data offset")
        p.checksums.append(word(d, 16))
        p.protocol, body = "TCP", d[off:]
    else:
        if len(d) < 8:
            raise Fault("udp", "truncated")
        size = word(d, 4)
        if not 8 <= size <= len(d):
            raise Fault("udp", "bad length")
        p.checksums.append(word(d, 6))
        p.protocol, body = "UDP", d[8:size]
    s, t = struct.unpack_from("!HH", d)
    p.ports.extend((s, t))
    if proto == 6:
        flags = ",".join(flag for i, flag in enumerate(FLAGS) if d[13] & (1 << i))
        p.tail = f"TCP  [{flags}]"
        if detail:
            seq, ack = struct.unpack_from("!II", d, 4)
            p.layer("TCP", f"{s} → {t}   seq={seq}  flags={flags or '-'}  win={word(d, 14)}  ack={ack}")
    else:
        p.tail = "UDP"
        if detail:
            p.layer("UDP", f"{s} → {t}   len={size}")
    if body:
        ports = (80, 8080, 443) if proto == 6 else (53,)
        port = t if t in ports else s if s in ports else None
        if port == 53:
            info, end = dns(body)
            if detail:
                p.layer("DNS", info)
                p.layer("Wire", "hex=" + body.hex())
            p.application = "DNS " + info
            body = body[end:]
        elif port == 443:
            if detail:
                p.layer("TLS", "encrypted")
            p.application = "TLS encrypted"
        elif port:
            end = next((i for i, b in enumerate(body) if b == 10), len(body))
            info = esc(str(body[:end], "latin-1").rstrip("\r"))
            if detail:
                p.layer("HTTP", info)
            p.application = "HTTP " + info
            body = body[end + 1:]
    a, b = p.endpoints
    p.endpoints = f"{a}:{s}", f"{b}:{t}"
    return body


def decode(p, frame, detail):
    if len(frame) < 14:
        raise Fault("eth", "truncated")
    kind = word(frame, 12)
    if detail:
        p.layer("Ethernet", f"{frame[6:12].hex(':')} → {frame[:6].hex(':')}   type=0x{kind:04x}")
    d = frame[14:]
    if kind == 0x0806:
        if len(d) < 28:
            raise Fault("arp", "truncated")
        if d[:6] != b"\x00\x01\x08\x00\x06\x04":
            raise Fault("arp", "unsupported hw/proto pair")
        s, t, a, b, op = d[8:14].hex(":"), d[18:24].hex(":"), ip(d, 14), ip(d, 24), word(d, 6)
        if detail:
            p.layer("ARP", f"{s} → {t}   opcode={op}  {a} → {b}")
        if op == 1:
            p.tail = f"request  who-has  {b}"
        elif op == 2:
            p.tail = f"reply  {a}  is-at  {s}"
        else:
            p.tail = f"opcode={op}  {a} → {b}"
        p.hosts.extend((a, b))
        p.endpoints = s, t
        p.protocol = p.network = "ARP"
        return d[28:]
    if kind != 0x0800:
        p.tail = f"type=0x{kind:04x}"
        return d
    if len(d) < 20:
        raise Fault("ipv4", "truncated")
    off, size = (d[0] & 15) * 4, word(d, 2)
    if d[0] >> 4 != 4 or not 20 <= off <= size <= len(d):
        raise Fault("ipv4", "bad header length or version")
    s, t, proto = ip(d, 12), ip(d, 16), d[9]
    if detail:
        p.layer("IPv4", f"{s} → {t}   ttl={d[8]}  proto={proto}  len={size}  id=0x{word(d, 4):04x}")
    p.checksums.append(word(d, 10))
    p.network = "IPv4"
    p.hosts.extend((s, t))
    p.endpoints = s, t
    if word(d, 6) & 0x3fff:
        p.tail = "frag"
    elif proto in (1, 6, 17):
        return transport(p, proto, d[off:size], detail)
    else:
        p.tail = f"proto={proto}"
    return d[off:size]


def parse(frame, *, detail=False):
    frame = memoryview(frame)
    p = Packet()
    try:
        rest = decode(p, frame, detail)
    except Fault as exc:
        p.error = exc.args
        p.tail = f"malformed={p.error[0]}"
        if detail:
            p.layer("Malformed", p.error[0])
    else:
        if p.network != "ARP":
            p.tail += f"  len={len(rest)}"
        if p.application:
            p.tail += "  " + p.application
        elif rest:
            info = "hex=" + rest[:16].hex()
            p.tail += "  " + info
            if detail:
                p.layer("Payload", info)
    if p.network == "other" and len(frame) >= 14:
        p.endpoints = frame[6:12].hex(":"), frame[:6].hex(":")
    return p
