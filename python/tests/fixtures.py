import socket, struct

SRC, DST = "aabbccddeeff", "112233445566"
def eth(etype, body):
    return struct.pack("!6s6sH", bytes.fromhex(DST), bytes.fromhex(SRC), etype) + body
def ip4(proto, body, flags=0, frag=0, ihl=5, tlen=None, opts=b"", pad=b"", src="192.168.0.5", dst="8.8.8.8", ttl=64):
    tlen = ihl * 4 + len(body) if tlen is None else tlen
    return eth(0x0800, struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, tlen, 0x1c46, (flags << 13) | frag, ttl,
                                   proto, 0, socket.inet_aton(src), socket.inet_aton(dst)) + opts + body + pad)
def arp(op=1, htype=1, ptype=0x0800, hlen=6, plen=4, cut=0):
    body = struct.pack("!HHBBH6s4s6s4s", htype, ptype, hlen, plen, op, bytes.fromhex(SRC),
                       socket.inet_aton("192.168.0.5"), b"\x00" * 6, socket.inet_aton("192.168.0.1"))
    return eth(0x0806, body[:len(body) - cut])
def tcp(sport=52134, dport=80, flags=0x02, off=5, body=b"", ack=0):
    return struct.pack("!HHIIBBHHH", sport, dport, 1234567, ack, off << 4, flags, 64240, 0, 0) + body
def udp(body, sport=51000, dport=53, ulen=None):
    return struct.pack("!HHHH", sport, dport, 8 + len(body) if ulen is None else ulen, 0) + body
def dns(qname=b"\x07example\x03com\x00", qd=1, tail=b"\x00\x01\x00\x01"):
    return struct.pack("!6H", 0x1234, 0x0100, qd, 0, 0, 0) + qname + tail
ICMP_ECHO = ip4(1, struct.pack("!BBH", 8, 0, 0) + b"\x00\x01\x00\x01")
TCP_SYN, DNS_QUERY, ARP_REQ = ip4(6, tcp()), ip4(17, udp(dns())), arp()
TRUNCATED = eth(0x0800, b"\x45\x00\x00\x1c\x00\x00")

def dns_rr(typ=1, cls=1, body=b"\x01\x02\x03\x04", size=None, name=b"\xc0\x0c"):
    return name + struct.pack("!HHIH", typ, cls, 60, len(body) if size is None else size) + body


def dns_packet(records, question=None, qd=1):
    question = dns()[12:] if question is None else question
    return ip4(17, udp(struct.pack("!6H", 1, 0x8180, qd, len(records), 0, 0) + question + b"".join(records)))
