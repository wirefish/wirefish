#!/usr/bin/env bash
# 5종 명령어(nslookup·curl·netstat·ping·traceroute) 증거를 새 디렉터리에 보존한다.
# 결과 판정은 scripts/verify.sh에서 수행한다.
set -euo pipefail
usage='사용법: [PING_TARGET=... TRACE_TARGET=... TRACE_HOPS=15 TRACE_PROBES=3] ./scripts/collect-analysis.sh <python|rust> <인터페이스> <새 결과 디렉터리>'
if [ "${1:-}" = '--help' ] || [ "${1:-}" = '-h' ]; then
  echo "$usage"
  exit 0
fi
[ "$#" -eq 3 ] || { echo "$usage" >&2; exit 1; }
impl=$1 iface=$2 out=$3
case "$impl" in
  python)
    runtime_tool=python3
    capture_cmd=(python3 python/src/capture.py)
    ;;
  rust)
    runtime_tool=cargo
    ;;
  *)
    echo "지원하지 않는 구현입니다: $impl (python 또는 rust)" >&2
    exit 1
    ;;
esac

timer=timeout
case "$(uname -s)" in
  Darwin)
    network_tool=ifconfig
    ipv4=''
    command -v timeout >/dev/null || timer=gtimeout
    ;;
  Linux) network_tool=ip; ipv4=-4 ;;
  *) echo 'macOS 또는 Linux에서 실행하세요.' >&2; exit 1 ;;
esac
for tool in "$runtime_tool" "$network_tool" nslookup curl netstat ping traceroute tshark "$timer" sudo; do
  command -v "$tool" >/dev/null || { echo "필요한 도구가 없습니다: $tool" >&2; exit 1; }
done
cd "$(dirname "$0")/.."
if [ "$impl" = rust ]; then
  cargo build --manifest-path rust/Cargo.toml --locked
  rust_target=$(cargo metadata --manifest-path rust/Cargo.toml --no-deps --format-version 1 2>/dev/null | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p' || true)
  capture_cmd=("${rust_target:-${CARGO_TARGET_DIR:-./rust/target}}/debug/wirefish")
fi
: "${DNS_TARGET:=example.com}" "${DNS_SERVER:=8.8.8.8}" "${HTTP_URL:=http://example.com/}" \
  "${HTTP_HOST:=example.com}" "${PING_TARGET:=8.8.8.8}" "${TRACE_TARGET:=8.8.8.8}" \
  "${TRACE_HOPS:=5}" "${TRACE_PROBES:=1}" "${CAPTURE_SEC:=12}"

if [ "$network_tool" = ifconfig ]; then
  ifconfig "$iface" >/dev/null
else
  ip link show dev "$iface" >/dev/null
fi
sudo -v
umask 077
mkdir -- "$out"  # 기존 자료 덮어쓰기 방지
out=$(cd "$out" && pwd)
capture_pid='' curl_pid=''
# 실패 시에도 timeout이 캡처를 종료할 때까지 기다려 파일과 소켓을 닫는다.
trap 'for pid in "$capture_pid" "$curl_pid"; do [ -n "$pid" ] && wait "$pid" || :; done' EXIT

{
  date +%Y-%m-%dT%H:%M:%S%z
  uname -a
  echo "impl=$impl"
  if [ "$impl" = python ]; then
    python3 -V
  else
    cargo --version
  fi
  if [ "$network_tool" = ifconfig ]; then
    ifconfig "$iface"
    netstat -rn
  else
    ip -br addr
    ip route
  fi
  cat /etc/resolv.conf
} > "$out/environment.txt"

run_command() {
  local name=$1 code=0; shift
  printf '%q ' "$@" > "$out/$name.command"; printf '\n' >> "$out/$name.command"
  "$@" > "$out/$name.txt" 2>&1 || code=$?
  echo "$code" > "$out/$name.exit"
}

start_capture() {
  local name=$1
  sudo -n "$timer" -s INT -k 3 --preserve-status "$CAPTURE_SEC" "${capture_cmd[@]}" \
    -i "$iface" -v -w "$out/$name.pcap" > "$out/$name.capture.txt" 2> "$out/$name.capture.err" &
  capture_pid=$!
  for ((i=0; i<100; i++)); do
    grep -q '22번 포트' "$out/$name.capture.err" && return
    kill -0 "$capture_pid" 2>/dev/null || break
    sleep 0.05
  done
  cat "$out/$name.capture.err" >&2
  echo '캡처를 시작하지 못했습니다.' >&2
  return 1
}

finish_capture() {
  local name=$1
  wait "$capture_pid"; capture_pid=''
  tshark -r "$out/$name.pcap" > "$out/$name.packets.txt" 2> "$out/$name.tshark.err"
}

capture_run() {
  local cap=$1 cmd=$2; shift 2
  start_capture "$cap"
  run_command "$cmd" "$@"
  finish_capture "$cap"
}

capture_run dns nslookup "$timer" 8 nslookup -type=A "$DNS_TARGET" "$DNS_SERVER"

start_capture http
# 연결 중과 종료 후를 기록한다. netstat 자체는 패킷을 생성하지 않는다.
run_command curl "$timer" 8 curl --noproxy '*' -4 -v --max-time 6 "$HTTP_URL" &
curl_pid=$!
for ((i=0; i<80; i++)); do
  { date +%Y-%m-%dT%H:%M:%S%z; netstat -an; } >> "$out/netstat.txt"
  sleep 0.1
done
wait "$curl_pid"; curl_pid=''
finish_capture http
stream=$(tshark -r "$out/http.pcap" -Y "http.host == \"$HTTP_HOST\"" -T fields -e tcp.stream 2>> "$out/http.tshark.err" | sort -nu | sed -n '1p')
if [ -n "$stream" ]; then
  tshark -r "$out/http.pcap" -q -z "follow,tcp,ascii,$stream" > "$out/http.stream.txt" 2>> "$out/http.tshark.err"
fi

capture_run ping ping "$timer" 8 ping $ipv4 -c 5 -i 0.5 "$PING_TARGET"
capture_run trace traceroute "$timer" 10 traceroute $ipv4 -n -m "$TRACE_HOPS" -q "$TRACE_PROBES" -w 1 "$TRACE_TARGET"

printf '분석 자료(%s): %s\n' "$impl" "$out"
