#!/usr/bin/env bash
# macOS·Linux 통합 검증. docs/features/requirements.md 완료 정의와 필터·통계·장애 주입을
# Python·Rust 두 구현에 대해 동일한 하네스로 실행한다.
#   ./scripts/verify.sh [--python|--rust|--all] [iface|--offline]
#   root로 실행하지 말 것 — 비-root 실패 경로를 확인한다.
# 실기 필드 대조에는 tshark를 사용한다.
# ponytail: set -e 대신 검사마다 && 체인. -e는 if 조건 안에서 어차피 꺼져 헛된 안심만 준다.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1                   # 어디서 실행해도 저장소 루트를 기준으로 검사한다

TARGET='all'
OFFLINE=0
IFACE=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    --python) TARGET='python' ;;
    --rust) TARGET='rust' ;;
    --all) TARGET='all' ;;
    --offline) OFFLINE=1 ;;
    -h|--help)
      echo '사용법: ./scripts/verify.sh [--python|--rust|--all] [iface|--offline]'
      exit 0
      ;;
    -*)
      echo "알 수 없는 옵션입니다: $1" >&2
      exit 1
      ;;
    *)
      if [ -n "$IFACE" ]; then
        echo "인터페이스는 하나만 지정하세요: $1" >&2
        exit 1
      fi
      IFACE=$1
      ;;
  esac
  shift
done

IMPLS=()
case "$TARGET" in
  all) IMPLS=(python rust) ;;
  python) IMPLS=(python) ;;
  rust) IMPLS=(rust) ;;
esac
has_impl() {
  local want=$1 item
  for item in "${IMPLS[@]}"; do
    [ "$item" = "$want" ] && return 0
  done
  return 1
}

RUST_TARGET_DIR=$(cargo metadata --manifest-path rust/Cargo.toml --no-deps --format-version 1 2>/dev/null | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
RUST_BIN="${RUST_TARGET_DIR:-${CARGO_TARGET_DIR:-./rust/target}}/debug/wirefish"
T=$(mktemp -d)
# kill "${TRAFFIC:-0}" 로 쓰면 미설정 시 0 = 프로세스 그룹 전체를 죽인다.
stop_traffic() {
  if [ -n "${TRAFFIC:-}" ]; then
    kill "$TRAFFIC" 2>/dev/null || :
    wait "$TRAFFIC" 2>/dev/null || :
    TRAFFIC=''
  fi
}
trap 'stop_traffic; rm -rf "$T"' EXIT

pass=0 fail=0 skip=0
say() { printf '\n%s\n' "$1"; }
ok()  { printf '  PASS  %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf '  FAIL  %s\n' "$1"; fail=$((fail + 1)); }
meh() { printf '  SKIP  %s — %s\n' "$1" "$2"; skip=$((skip + 1)); }   # 미확인. 실패가 아니다
try() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }

# 캡처한 값과 tshark 값을 비교한다. 한쪽이라도 비면 그 시점 트래픽이 없었다는 뜻 → 미확인.
compare() {
  local label=$1 mine=$2 ref=$3
  if [ ! -s "$mine" ] || [ ! -s "$ref" ]; then meh "$label" '대조할 트래픽이 없었다'
  elif diff "$mine" "$ref"; then ok "$label"
  else bad "$label"; fi
}

# 메시지 1줄 + 종료 코드 1, 트레이스백 없음.
exits1_clean() {
  local rc=0
  "$@" >/dev/null 2>"$T/err" || rc=$?
  test "$rc" -eq 1 && test "$(wc -l < "$T/err")" -eq 1 && ! grep -q Traceback "$T/err"
}

missing_tools() {
  local tool
  for tool in "$@"; do command -v "$tool" >/dev/null || printf '%s ' "$tool"; done
}

judge_analysis() {
  local impl=$1 dir=$2
  PYTHONPATH="$PWD/python/src${PYTHONPATH:+:$PYTHONPATH}" python3 - "$impl" "$dir" <<'PY'
import os, pathlib, re, struct, subprocess, sys

impl, root = sys.argv[1], pathlib.Path(sys.argv[2])
dns_target = os.environ.get('DNS_TARGET', 'example.com').rstrip('.')
trace_target = os.environ.get('TRACE_TARGET', '8.8.8.8')

for name in ('nslookup', 'curl', 'ping', 'traceroute'):
    assert (root / (name + '.exit')).read_text().strip() == '0', name + ' failed'

if impl == 'python':
    from parse import parse
    def load_pcap(name):
        data = (root / (name + '.pcap')).read_bytes()
        assert len(data) >= 24 and data[:4] == b'\xd4\xc3\xb2\xa1', name
        offset, result = 24, []
        while offset < len(data):
            _, _, size, _ = struct.unpack_from('<IIII', data, offset)
            raw = data[offset + 16:offset + 16 + size]
            assert len(raw) == size
            p = parse(raw)
            assert not p.error, p.error
            result.append(p)
            offset += 16 + size
        return result

    dns = []
    for p in load_pcap('dns'):
        match = re.fullmatch(r'DNS id=\S+  flags=(\S+)  qd=\d+  (.*?)  qtype=\S+  answers=(\S+)', p.application)
        if match and match[2] == dns_target:
            dns.append((int(match[1], 16), match[3]))
    http = [p for p in load_pcap('http') if p.protocol == 'TCP' and 80 in p.ports]
    flags = {f for p in http for f in p.tail.partition('[')[2].partition(']')[0].split(',')}
    has_http_req = any(p.application.startswith('HTTP GET ') for p in http)
    has_http_res = any(p.application.startswith('HTTP HTTP/') for p in http)
    http_ends = [p.endpoints for p in http if p.ports[1] == 80]
    echo = [m.groups() for p in load_pcap('ping') if (m := re.match(r'ICMP  type=([08])  id=(\S+) seq=(\d+)', p.tail))]
    echo_reqs = {(i, s) for t, i, s in echo if t == '8'}
    echo_reps = {(i, s) for t, i, s in echo if t == '0'}
    trace = load_pcap('trace')
    has_probe = any(p.protocol == 'UDP' and p.hosts[1] == trace_target and
                    33434 <= p.ports[1] <= 33534 for p in trace)
    has_quoted = any(p.protocol == 'ICMP' and len(p.hosts) == 4 and p.hosts[3] == trace_target
                     and p.ports and 33434 <= p.ports[1] <= 33534 for p in trace)
else:
    def load_text(name):
        errors = (root / (name + '.capture.err')).read_text().splitlines()
        assert not any(line.startswith('[ERROR]') for line in errors), errors
        detail = (root / (name + '.capture.txt')).read_text()
        return [dict(re.findall(r'^ +\[(\w+)\]  (.*)$', rec, flags=re.M))
                for rec in re.split(r'^\[Ethernet\] ', detail, flags=re.M)[1:]]

    dns_rows = [p['DNS'].split() for p in load_text('dns') if 'DNS' in p]
    dns = [(int(row[1].split('=')[1], 16), row[5].split('=')[1])
           for row in dns_rows if row[3] == dns_target]
    http = [(p, p['TCP'].split()) for p in load_text('http') if 'TCP' in p]
    http = [(p, tcp) for p, tcp in http if '80' in (tcp[0], tcp[2])]
    flags = {flag for _, tcp in http for flag in tcp[4].split('=')[1].split(',')}
    has_http_req = any(p.get('HTTP', '').startswith('GET ') for p, _ in http)
    has_http_res = any(p.get('HTTP', '').startswith('HTTP/') for p, _ in http)
    http_ends = [(f'{ip[0]}:{tcp[0]}', f'{ip[2]}:{tcp[2]}')
                 for p, tcp in http if 'IPv4' in p and tcp[2] == '80' for ip in [p['IPv4'].split()]]
    assert (root / 'http.stream.txt').is_file(), 'HTTP stream export missing'
    pings = [p['ICMP'].split() for p in load_text('ping') if 'ICMP' in p]
    echo_reqs = {tuple(row[3:5]) for row in pings if row[0] == 'type=8' and len(row) == 5}
    echo_reps = {tuple(row[3:5]) for row in pings if row[0] == 'type=0' and len(row) == 5}
    trace = load_text('trace')
    has_probe = any(p['IPv4'].split()[2] == trace_target and 33434 <= int(p['UDP'].split()[2]) <= 33534
                    for p in trace if 'UDP' in p)
    quoted_udp = [p['Quoted'].split() for p in trace
                  if 'Quoted' in p and p['ICMP'].split()[0] in ('type=11', 'type=3')]
    has_quoted = any(len(row) == 9 and row[2] == trace_target and row[4] == 'proto=17'
                     and 33434 <= int(row[8]) <= 33534 for row in quoted_udp)

assert any(not f & 0x8000 for f, _ in dns), 'DNS query missing'
answers = [a for f, data in dns if f & 0x8000 and data != '-' for a in data.split(',')]
lookup = (root / 'nslookup.txt').read_text()
assert answers and all(a in lookup for a in answers), 'DNS answer mismatch'
assert 'SYN' in flags, 'TCP SYN missing'
assert flags & {'FIN', 'RST'}, 'TCP termination missing'
assert has_http_req, 'HTTP request missing'
assert has_http_res, 'HTTP response missing'
sessions = (root / 'netstat.txt').read_text()
# Darwin netstat separates IPv4 addresses and ports with a dot.
sessions = re.sub(r'\b((?:\d+\.){3}\d+)\.(\d+)\b', r'\1:\2', sessions)
assert any(re.search(r'\b' + re.escape(src) + r'\s+' + re.escape(dst)
                     + r'\s+(ESTABLISHED|TIME_WAIT|CLOSE_WAIT|FIN_WAIT1|FIN_WAIT2|LAST_ACK|CLOSING)\b',
                     sessions) for src, dst in http_ends), 'matching netstat session missing'
assert echo_reqs & echo_reps, 'matching ICMP Echo request/reply pair missing'
assert has_probe, 'traceroute UDP probe missing'
assert has_quoted, 'ICMP response quoting traceroute probe missing (parser)'
quoted = subprocess.run(['tshark', '-r', str(root / 'trace.pcap'), '-Y',
                         f'(icmp.type == 11 || icmp.type == 3) && ip.dst == {trace_target} && udp.dstport >= 33434 && udp.dstport <= 33534',
                         '-T', 'fields', '-e', 'frame.number'], capture_output=True, text=True, check=True)
assert quoted.stdout.strip(), 'ICMP response quoting traceroute probe missing (tshark)'
PY
}

mock_analysis_check() (
  local impl=$1
  export -f judge_analysis
  PYTHONPATH="$PWD/python/src:$PWD/python/tests${PYTHONPATH:+:$PYTHONPATH}" python3 - "$impl" <<'PY'
import contextlib, os, pathlib, struct, subprocess, sys, tempfile

impl = sys.argv[1]
with tempfile.TemporaryDirectory() as d:
    folder = pathlib.Path(d)
    binaries = folder / 'bin'
    binaries.mkdir()
    stubs = {
        'uname': 'echo "${MOCK_OS:-Linux}"', 'ifconfig': 'exit 0', 'ip': 'exit 0', 'date': 'echo 2026-11-04T00:00:00+00:00',
        'cat': 'if [ "$1" = /etc/resolv.conf ]; then echo "nameserver 8.8.8.8"; else exec /bin/cat "$@"; fi',
        'sudo': 'if [ "$1" = -v ]; then exit 0; fi; shift; exec "$@"',
        'nslookup': 'echo "Name: example.com"; exit "${MOCK_LOOKUP_EXIT:-0}"',
        'curl': 'echo "HTTP/1.1 200 OK"', 'netstat': 'echo "tcp session"',
        'ping': 'echo "64 bytes from 8.8.8.8: icmp_seq=1 ttl=57 time=1.2 ms"',
        'traceroute': 'echo "1 192.0.2.1"',
        'sleep': 'exec /bin/sleep 0.01', 'tshark': 'if [ "${MOCK_EMPTY_TSHARK:-0}" = 0 ]; then echo 1; fi',
        'timeout': '''if [ "$1" != -s ]; then shift; exec "$@"; fi
if [ "${MOCK_CAPTURE_FAILURE:-0}" = 1 ]; then echo "capture failed" >&2; exit 1; fi
while [ "$#" -gt 0 ]; do
  if [ "$1" = -w ]; then shift; printf pcap > "$1"; fi
  shift
done
echo '22번 포트(SSH)는 기본 제외됩니다.' >&2
echo 'captured 1'
''',
    }
    for name, body in stubs.items():
        script = binaries / name
        script.write_text('#!/bin/bash\n' + body + '\n')
        script.chmod(0o755)
    env = dict(os.environ, PATH=str(binaries) + os.pathsep + os.environ['PATH'])
    def collect(destination, **extra):
        return subprocess.run(['bash', 'scripts/collect-analysis.sh', impl, 'test0', str(destination)],
                              env=dict(env, **extra), capture_output=True, text=True, timeout=10)
    mac = folder / 'mac'
    darwin = collect(mac, MOCK_OS='Darwin')
    assert darwin.returncode == 0, darwin.stderr
    for name in ('ping', 'traceroute'):
        assert '-4' not in (mac / (name + '.command')).read_text().split()
    result = folder / 'result'
    completed = collect(result)
    assert completed.returncode == 0, completed.stderr
    for path in (result, result / 'environment.txt', result / 'http.stream.txt'):
        assert path.stat().st_mode & 0o077 == 0
    for name in ('dns', 'http', 'ping', 'trace'):
        assert (result / (name + '.pcap')).read_bytes() == b'pcap'
        assert (result / (name + '.packets.txt')).is_file()
    assert (result / 'http.stream.txt').is_file() and (result / 'netstat.txt').is_file()
    assert (result / 'nslookup.exit').read_text().strip() == '0'
    assert (result / 'ping.exit').read_text().strip() == '0'
    assert collect(result).returncode != 0
    assert (result / 'dns.pcap').read_bytes() == b'pcap'
    failed_command = folder / 'failed-command'
    assert collect(failed_command, MOCK_LOOKUP_EXIT='2').returncode == 0
    assert (failed_command / 'nslookup.exit').read_text().strip() == '2'
    assert collect(folder / 'failed-capture', MOCK_CAPTURE_FAILURE='1').returncode != 0

    evidence = folder / 'evidence'
    evidence.mkdir()
    for name in ('nslookup', 'curl', 'ping', 'traceroute'):
        (evidence / (name + '.exit')).write_text('0\n')
    (evidence / 'http.stream.txt').write_text('GET / HTTP/1.1\nHTTP/1.1 200 OK\n')
    session = evidence / 'netstat.txt'
    if impl == 'python':
        import capture, fixtures
        def rr(typ=1, cls=1, body=b'\x01\x02\x03\x04'):
            return b'\xc0\x0c' + struct.pack('!HHIH', typ, cls, 60, len(body)) + body
        def dns_packet(records):
            return fixtures.ip4(17, fixtures.udp(struct.pack('!6H', 1, 0x8180, 1, len(records), 0, 0)
                                                   + fixtures.dns()[12:] + b''.join(records)))
        def write_cap(name, frames):
            path = evidence / (name + '.pcap')
            path.unlink(missing_ok=True)
            with contextlib.closing(capture.PcapWriter(path)) as writer:
                for frame in frames:
                    writer.write(0, frame)
        write_cap('dns', [fixtures.DNS_QUERY, dns_packet([rr()])])
        write_cap('http', [fixtures.TCP_SYN,
                           fixtures.ip4(6, fixtures.tcp(flags=0x18, body=b'GET / HTTP/1.1\r\n')),
                           fixtures.ip4(6, fixtures.tcp(sport=80, dport=52134, flags=0x18,
                                                        body=b'HTTP/1.1 200 OK\r\n')),
                           fixtures.ip4(6, fixtures.tcp(flags=0x11))])
        echo_req = fixtures.ip4(1, struct.pack('!BBHHH', 8, 0, 0, 7, 1) + b'abcd')
        echo_rep = fixtures.ip4(1, struct.pack('!BBHHH', 0, 0, 0, 7, 1) + b'abcd', src='8.8.8.8', dst='192.168.0.5')
        write_cap('ping', [echo_req, echo_rep])
        probe = fixtures.ip4(17, fixtures.udp(b'probe', dport=33434), ttl=1)
        reply11 = fixtures.ip4(1, struct.pack('!BBHI', 11, 0, 0, 0) + probe[14:42], src='192.168.0.1', dst='192.168.0.5')
        reply3 = fixtures.ip4(1, struct.pack('!BBHI', 3, 3, 0, 0) + probe[14:42], src='8.8.8.8', dst='192.168.0.5')
        write_cap('trace', [probe, reply11, reply3])
        (evidence / 'nslookup.txt').write_text('example.com 1.2.3.4\n')
        (evidence / 'ping.txt').write_text('64 bytes from 8.8.8.8: icmp_seq=1 ttl=57 time=1.2 ms\n')
        good_session = 'tcp 0 0 192.168.0.5:52134 8.8.8.8:80 TIME_WAIT\n'
        alt_session = 'tcp 0 0 192.168.0.5:52134 8.8.8.8:80 ESTABLISHED\n'
        bad_session = 'tcp 0 0 192.168.0.5:9999 8.8.8.8:80 TIME_WAIT\n'
        drop_ping = lambda: write_cap('ping', [echo_req])
        restore_ping = lambda: write_cap('ping', [echo_req, echo_rep])
        drop_trace = lambda: write_cap('trace', [probe])
    else:
        reference = pathlib.Path('fixtures/reference-output.txt').read_text().strip().split('\n\n')
        def write_txt(name, records):
            details = [packet.split('\n', 1)[1] for packet in records]
            (evidence / (name + '.capture.txt')).write_text('\n'.join(details) + '\n')
            (evidence / (name + '.capture.err')).touch()
        write_txt('dns', reference[2:4])
        write_txt('http', [*reference[4:8], reference[4].replace('flags=SYN', 'flags=FIN,ACK')])
        write_txt('ping', reference[9:11])
        probe = reference[2].split('      [DNS]', 1)[0].rstrip().replace('53001 → 53', '51001 → 33434')
        write_txt('trace', [probe, *reference[11:13]])
        (evidence / 'nslookup.txt').write_text('example.com 93.184.216.34 93.184.216.35\n')
        good_session = 'tcp 0 0 192.168.0.5:52134 93.184.216.34:80 TIME_WAIT\n'
        alt_session = 'tcp 0 0 192.168.0.5:52134 93.184.216.34:80 ESTABLISHED\n'
        bad_session = 'tcp 0 0 192.168.0.5:9999 93.184.216.34:80 TIME_WAIT\n'
        drop_ping = lambda: write_txt('ping', reference[9:10])
        restore_ping = lambda: write_txt('ping', reference[9:11])
        drop_trace = lambda: write_txt('trace', [probe])

    session.write_text(good_session)
    def judge(**extra):
        return subprocess.run(['bash', '-c', 'judge_analysis "$1" "$2"', 'bash', impl, str(evidence)],
                              env=dict(env, **extra), capture_output=True, text=True, timeout=10)
    checked = judge()
    assert checked.returncode == 0, checked.stderr
    session.write_text(good_session.replace(':', '.'))
    assert judge().returncode == 0
    assert judge(TRACE_TARGET='1.1.1.1').returncode != 0
    assert judge(DNS_TARGET='other.example').returncode != 0
    assert judge(MOCK_EMPTY_TSHARK='1').returncode != 0
    if impl == 'rust':
        capture_error = evidence / 'dns.capture.err'
        capture_error.write_text('[ERROR] dns: truncated header\n')
        assert judge().returncode != 0
        capture_error.write_text('')
    session.write_text(bad_session)
    assert judge().returncode != 0
    session.write_text(alt_session)
    assert judge().returncode == 0
    drop_ping()
    assert judge().returncode != 0
    restore_ping()
    drop_trace()
    assert judge().returncode != 0
PY
)

say '정적 검사 (OS 무관)'
try '공통  분석 수집 스크립트 문법' bash -n scripts/collect-analysis.sh

if has_impl python; then
  py_no_send() {   # '! grep'은 파일 없음(코드 2)까지 통과로 뒤집는다. 코드를 받아 판정한다.
    local rc=0
    grep -nE '\.(send|sendall|sendto)\(' ./python/src/*.py || rc=$?
    test "$rc" -eq 1                                # 0=송신 호출 발견, 2=읽기 오류, 1=없음
  }
  py_selfcheck() { python3 python/src/capture.py >/dev/null; }
  py_tui_selfcheck() { python3 python/src/tui.py --selfcheck >/dev/null; }
  py_local_checks() {
    test "$(cat python/src/{capture,parse,output,selfcheck}.py | wc -l)" -le 500 &&
    mock_analysis_check python
  }
  try '[python] 완료정의5  소켓 송신 호출 없음' py_no_send
  try '[python] 완료정의4  무인자 자체 점검' py_selfcheck
  try '[python] TUI  오프라인 자체 점검' py_tui_selfcheck
  try '[python] 파서·캡처·TUI 단위 테스트' env PYTHONPATH="$PWD/python/src" python3 python/tests/test_parser.py
  try '[python] CLI 소스 500줄·분석 모의 수집·판정' py_local_checks
fi

if has_impl rust; then
  cargo build --manifest-path rust/Cargo.toml --locked || exit 1
  rs_no_send() {
    local rc=0
    grep -nE 'libc::(send|sendto|sendmsg|sendmmsg)\(|\.(send_to|sendmsg)\(' ./rust/src/*.rs || rc=$?
    test "$rc" -eq 1
  }
  rs_selfcheck() { "$RUST_BIN" >/dev/null; }
  rs_tui_selfcheck() { "$RUST_BIN" tui --selfcheck >/dev/null; }
  rs_invalid_count() {
    exits1_clean "$RUST_BIN" -i test0 -c 0 &&
    exits1_clean "$RUST_BIN" -i test0 -c -1
  }
  rs_local_checks() { mock_analysis_check rust; }
  try '[rust] 완료정의5  소켓 송신 호출 없음' rs_no_send
  try '[rust] 완료정의4  무인자 자체 점검' rs_selfcheck
  try '[rust] TUI  오프라인 자체 점검' rs_tui_selfcheck
  try '[rust] 잘못된 캡처 개수에 한 줄 오류 출력' rs_invalid_count
  try '[rust] 프레임 출력 및 pcap 대조' cargo test --manifest-path rust/Cargo.toml --locked
  try '[rust] CLI 소스 500줄' test "$(cat rust/src/{capture,parse,output,selfcheck}.rs | wc -l)" -le 500
  try '[rust] 분석 모의 수집·판정' rs_local_checks
fi

GW=''
timer=timeout
network_tool=ip
arp_flag=-I
if [ "$OFFLINE" -eq 0 ]; then
  if [ "$(uname -s)" = Darwin ]; then
    network_tool=ifconfig
    arp_flag=-i
    command -v timeout >/dev/null || timer=gtimeout
    route_info=$(route -n get default 2>/dev/null)
    IFACE=${IFACE:-$(awk '/interface:/{print $2}' <<< "$route_info")}
    GW=$(awk '/gateway:/{print $2}' <<< "$route_info")
  else
    IFACE=${IFACE:-$(ip route 2>/dev/null | awk '/^default/{print $5; exit}')}
    GW=$(ip route 2>/dev/null | awk '/^default/{print $3; exit}')
  fi
fi
lack=$(missing_tools tshark dig curl arping ping "$timer" sudo)

run_live_suite() {
  local impl=$1 dir="$T/live-$1"
  local -a cmd
  mkdir -p "$dir"
  if [ "$impl" = python ]; then
    cmd=(python3 python/src/capture.py)
  else
    cmd=("$RUST_BIN")
  fi

  say "실기 검증 [$impl] — iface=$IFACE gw=${GW:-없음}"
  # 모든 캡처에 시간 제한. -s INT면 정상 종료해 통계까지 찍고,
  # --preserve-status가 timeout의 124 대신 wirefish의 종료 코드를 그대로 넘긴다.
  cap() { local s=$1; shift
    sudo "$timer" -s INT --preserve-status "$s" "${cmd[@]}" -i "$IFACE" "$@"; }

  c1() { local out
         cap 30 -c 50 -w "$dir/c1.pcap" > "$dir/c1.txt" &&
         awk '/^[0-9][0-9]:[0-9][0-9]:[0-9][0-9][.]/{n++} END {exit(n != 50)}' "$dir/c1.txt" &&
         grep -q '^captured 50 ' "$dir/c1.txt" &&
         out=$(tshark -r "$dir/c1.pcap") &&
         test "$(printf '%s\n' "$out" | wc -l)" -eq 50; }
  try "[$impl] 완료정의1  캡처 50개 = pcap 50개" c1

  # 필드 대조는 한 번 잡아 두 번 본다. 필터 없이, IPv4 비단편 트래픽으로.
  cap 30 -c 20 -v -w "$dir/f.pcap" > "$dir/f.txt"

  # ① /\[IPv4\]/의 대괄호가 Ethernet 줄의 (IPv4)를 걸러낸다. 빼면 대조가 조용히 깨진다.
  awk '/\[IPv4\]/ {gsub(/ttl=|proto=/, ""); print $2, $4, $5, $6}' "$dir/f.txt" > "$dir/mine"
  tshark -r "$dir/f.pcap" -Y 'eth.type == 0x0800' -T fields -E occurrence=f \
    -e ip.src -e ip.dst -e ip.ttl -e ip.proto | tr '\t' ' ' > "$dir/ref"
  compare "[$impl] 완료정의2①  IPv4 src·dst·ttl·proto" "$dir/mine" "$dir/ref"

  # ② 재조립을 끄고 최외곽 헤더만 본다(ICMP 안에 인용된 내부 헤더 제외).
  awk '/\[TCP\]/ {gsub(/seq=|ack=/, ""); print $2, $4, $5, $8}' "$dir/f.txt" > "$dir/mine"
  tshark -r "$dir/f.pcap" -o tcp.desegment_tcp_streams:FALSE \
    -Y 'eth.type == 0x0800 and ip.proto == 6 and ip.frag_offset == 0 and ip.flags.mf == 0' \
    -T fields -E occurrence=f -e tcp.srcport -e tcp.dstport -e tcp.seq_raw -e tcp.ack_raw | tr '\t' ' ' > "$dir/ref"
  compare "[$impl] 완료정의2②  TCP sport·dport·원본 seq·ack" "$dir/mine" "$dir/ref"

  # 종료 요약을 라벨로 읽는다(위치가 아니라). captured N | TCP n UDP n ICMP n ARP n other n
  # ARP는 캡처와 같은 sudo 안에서 만든다(아래 traffic 주석). arping은 20초 뒤 스스로 끝난다.
  c3() { sudo sh -c '[ -n "$2" ] && { sleep 0.2; arping -c 20 "$3" "$1" "$2"; } </dev/null >/dev/null 2>&1 &
           iface=$1; timer=$4; shift 4
           exec "$timer" -s INT --preserve-status 45 "$@" -i "$iface" -c 60' \
           sh "$IFACE" "$GW" "$arp_flag" "$timer" "${cmd[@]}" > "$dir/c3.txt" &&
         tail -1 "$dir/c3.txt" | awk '{for (i = 1; i < NF; i++) v[$i] = $(i + 1)}
           END {exit !(v["TCP"] > 0 && v["UDP"] > 0 && v["ICMP"] > 0 && v["ARP"] > 0)}'; }
  try "[$impl] 완료정의3  TCP·UDP·ICMP·ARP 네 카운터 모두 >0" c3

  say "필터 · 통계 [$impl]"
  cap 30 -p tcp -c 10 -w "$dir/ftr.pcap" > "$dir/ftr.txt"
  # 거른 것과 남긴 것을 함께 센다. 한쪽만 보면 캡처가 0건이어도 통과한다.
  TS='$1 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9][.]/'
  no_icmp() { awk "$TS"' && $6 == "ICMP" {n++} END {exit(n + 0 != 0)}' "$dir/ftr.txt"; }
  ten_tcp() { awk "$TS"' && $6 == "TCP"  {n++} END {exit(n + 0 != 10)}' "$dir/ftr.txt"; }
  pcap_ftr() { local bad_pkts
               test -s "$dir/ftr.pcap" && bad_pkts=$(tshark -r "$dir/ftr.pcap" -Y 'not tcp') && test -z "$bad_pkts"; }
  dns_seen() { cap 45 -c 40 -v > "$dir/dns.txt" && grep -q 'example.com' "$dir/dns.txt"; }
  counted()  { cap 20 -c 5 | tail -1 | grep -q '^captured 5 '; }
  try "[$impl] 필터  -p tcp 출력에 ICMP 없음" no_icmp
  try "[$impl] 필터  -p tcp 출력에 TCP 10개" ten_tcp
  try "[$impl] 필터  -w는 통과분만 기록" pcap_ftr
  try "[$impl] 통계  -v 출력에 DNS qname example.com" dns_seen
  try "[$impl] 통계  -c 5 종료 요약이 captured 5" counted

  say "장애 주입 [$impl]"
  sigint() { cap 5 > "$dir/int.txt" 2>"$dir/int.err" &&
             grep -q '^captured ' "$dir/int.txt" && ! grep -q Traceback "$dir/int.err"; }
  try "[$impl] 장애  -i nosuch0" exits1_clean sudo "$timer" 10 "${cmd[@]}" -i nosuch0
  try "[$impl] 장애  -w /nosuchdir/x.pcap (캡처 시작 전)" \
      exits1_clean sudo "$timer" 10 "${cmd[@]}" -i "$IFACE" -w /nosuchdir/x.pcap
  try "[$impl] 장애  Ctrl-C 후 통계 출력 + 종료 코드 0" sigint
  if [ "$(id -u)" -eq 0 ] || [ -r /dev/bpf0 ]; then meh "[$impl] 장애  비-root 권한 실패" '캡처 권한이 있다'
  else try "[$impl] 장애  비-root 권한 실패" exits1_clean "$timer" 10 "${cmd[@]}" -i "$IFACE"; fi
}

if [ "$OFFLINE" -eq 1 ] || [ -z "$IFACE" ] || [ -n "$lack" ]; then
  say '실기 검증 생략'
  if [ "$OFFLINE" -eq 1 ]; then
    meh '실기 검증 전체' '--offline 모드'
  else
    [ -z "$IFACE" ] && echo '  인터페이스를 못 찾았다. README에서 확인 후 ./scripts/verify.sh <iface>'
    [ -n "$lack" ] && echo "  없는 도구: $lack"
    meh '실기 검증 전체' '인터페이스나 도구가 없다'
  fi
else
  sudo -v || { echo '  sudo 권한 확인 실패'; exit 1; }
  # 검증 내내 트래픽을 흘린다. ponytail: 종료 시 kill만. 자식 ping·curl은 -W1/-m2로 알아서 끝난다.
  traffic() { while :; do
      ping -c1 -W1 8.8.8.8
      dig +short @8.8.8.8 example.com
      curl -s -m2 -o /dev/null http://example.com
    done; } >/dev/null 2>&1
  # 여기서 sudo 금지. 백그라운드 sudo(use_pty)가 전경 cap의 sudo와 겹치면 터미널 raw 모드
  # 저장·복원이 엇갈려 raw가 남고 출력이 계단처럼 밀린다. ARP는 c3의 sudo 안에서 만든다.
  traffic & TRAFFIC=$!

  for impl in "${IMPLS[@]}"; do
    run_live_suite "$impl"
  done
fi

stop_traffic
say '네트워크 명령어 연계 검증'
analysis_tools=$(missing_tools nslookup curl netstat ping traceroute tshark "$timer" "$network_tool" sudo)
if [ "$OFFLINE" -eq 1 ] || [ -z "$IFACE" ] || [ -n "$analysis_tools" ]; then
  if [ "$OFFLINE" -eq 1 ]; then
    meh 'nslookup·curl·netstat·ping·traceroute 실기' '--offline 모드'
  else
    meh 'nslookup·curl·netstat·ping·traceroute 실기' "인터페이스 또는 도구 부족:$analysis_tools"
  fi
else
  for impl in "${IMPLS[@]}"; do
    analysis_checks() {
      ./scripts/collect-analysis.sh "$impl" "$IFACE" "$T/analysis-$impl" || return 1
      judge_analysis "$impl" "$T/analysis-$impl"
    }
    try "[$impl] 명령어 출력·DNS 응답·HTTP 흐름·세션 상태·ping·traceroute" analysis_checks
  done
fi

say "PASS $pass   FAIL $fail   SKIP $skip"
[ "$skip" -gt 0 ] && echo 'SKIP은 미확인이다. 실패가 아니니 사유를 보고 재실행한다.'
exit $((fail > 0))
