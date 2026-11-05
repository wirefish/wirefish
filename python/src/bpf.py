"""Read-only Darwin BPF adapter. Layouts follow <net/bpf.h> and <net/if.h>."""
import errno
import fcntl
import os
import select
import struct

BIOCSBLEN = 0xC0044266
BIOCGBLEN, BIOCGDLT = 0x40044266, 0x4004426A
BIOCSETIF, BIOCIMMEDIATE = 0x8020426C, 0x80044270
HEADER = struct.Struct("=IIIIH")  # timeval32, caplen, datalen, hdrlen


def records(data):
    pos = 0
    while pos < len(data):
        if len(data) - pos < HEADER.size:
            raise OSError("잘린 BPF 헤더")
        sec, usec, size, original, header = HEADER.unpack_from(data, pos)
        end = pos + header + size
        if header < HEADER.size or end > len(data) or size != original or size > 65535:
            raise OSError("잘못된 BPF 프레임 길이")
        yield sec + usec / 1_000_000, data[pos + header:end]
        pos = (end + 3) & ~3


def device():
    for index in range(256):
        try:
            return os.open(f"/dev/bpf{index}", os.O_RDONLY)
        except OSError as exc:
            if exc.errno != errno.EBUSY:
                raise
    raise OSError("사용 가능한 BPF 장치가 없습니다")


class BPF:
    def __init__(self, iface):
        name = os.fsencode(iface)
        if not 0 < len(name) < 16 or b"\0" in name:
            raise OSError("잘못된 인터페이스 이름")
        self.fd = device()
        try:
            fcntl.ioctl(self.fd, BIOCSBLEN, struct.pack("=I", 128 * 1024))
            fcntl.ioctl(self.fd, BIOCSETIF, name.ljust(32, b"\0"))
            if self._get(BIOCGDLT) != 1:
                raise OSError("Ethernet 인터페이스가 필요합니다")
            fcntl.ioctl(self.fd, BIOCIMMEDIATE, struct.pack("=I", 1))
            self.size = self._get(BIOCGBLEN)
        except BaseException:
            self.close()
            raise
        self.pending = iter(())
        self.timeout = None

    def _get(self, request):
        return struct.unpack("=I", fcntl.ioctl(self.fd, request, bytes(4)))[0]

    def settimeout(self, seconds):
        self.timeout = seconds

    def read_frame(self):
        while True:
            frame = next(self.pending, None)
            if frame is not None:
                return frame
            if not select.select([self.fd], [], [], self.timeout)[0]:
                raise TimeoutError
            self.pending = records(os.read(self.fd, self.size))

    def close(self):
        os.close(self.fd)
