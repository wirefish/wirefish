#!/usr/bin/env bash
# macOS·Linux 통합 검증.
#   ./scripts/verify.sh [iface|--offline]
#   root로 실행하지 말 것 — 비-root 실패 경로를 확인한다.
# 실기 필드 대조에는 tshark를 사용한다.
# ponytail: set -e 대신 검사마다 && 체인. -e는 if 조건 안에서 어차피 꺼져 헛된 안심만 준다.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1                   # 어디서 실행해도 저장소 루트를 기준으로 검사한다

OFFLINE=0
IFACE=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    --offline) OFFLINE=1 ;;
    -h|--help)
      echo '사용법: ./scripts/verify.sh [iface|--offline]'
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

target_dir=${CARGO_TARGET_DIR:-target}
RUST_BIN="$target_dir/debug/wirefish"
JUDGE="$target_dir/debug/examples/check_analysis"
T=$(mktemp -d) || exit 1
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

# 메시지 1줄 + 종료 코드 1.
exits1_clean() {
  local rc=0
  "$@" >/dev/null 2>"$T/err" || rc=$?
  test "$rc" -eq 1 && test "$(wc -l < "$T/err")" -eq 1
}

missing_tools() {
  local tool
  for tool in "$@"; do command -v "$tool" >/dev/null || printf '%s ' "$tool"; done
}

mock_analysis_check() (
  set -e
  local bin="$T/bin" result="$T/result" mac="$T/mac"
  mkdir "$bin"
  stub() {
    printf '#!/bin/bash\n%s\n' "$2" > "$bin/$1"
    chmod +x "$bin/$1"
  }
  stub uname 'echo "${MOCK_OS:-Linux}"'
  stub ifconfig 'exit 0'
  stub ip 'exit 0'
  stub cat 'if [ "$1" = /etc/resolv.conf ]; then echo nameserver 8.8.8.8; else exec /bin/cat "$@"; fi'
  stub sudo 'if [ "$1" = -v ]; then exit 0; fi; shift; exec "$@"'
  stub nslookup 'echo "example.com 93.184.216.34 93.184.216.35"; exit "${MOCK_LOOKUP_EXIT:-0}"'
  stub curl 'echo "HTTP/1.1 200 OK"'
  stub netstat 'echo "tcp 0 0 192.168.0.5:52134 93.184.216.34:80 TIME_WAIT"'
  stub ping 'echo "64 bytes from 8.8.8.8: icmp_seq=1 ttl=57 time=1.2 ms"'
  stub traceroute 'echo "1 192.0.2.1"'
  stub sleep 'exec /bin/sleep 0.01'
  stub tshark 'if [ "${MOCK_EMPTY_TSHARK:-0}" = 0 ]; then echo 1; fi'
  stub timeout 'if [ "$1" != -s ]; then shift; exec "$@"; fi
    if [ "${MOCK_CAPTURE_FAILURE:-0}" = 1 ]; then echo "capture failed" >&2; exit 1; fi
    while [ "$#" -gt 0 ]; do
      if [ "$1" = -w ]; then printf pcap > "$2"; break; fi
      shift
    done
    echo "22번 포트(SSH)는 기본 제외됩니다." >&2
    echo "captured 1"'
  export PATH="$bin:$PATH" DNS_TARGET=example.com TRACE_TARGET=8.8.8.8
  collect() { ./scripts/collect-analysis.sh test0 "$1" >/dev/null; }
  reject() { if "$@" >/dev/null 2>&1; then echo "예상과 달리 성공: $*" >&2; exit 1; fi; }
  MOCK_OS=Darwin collect "$mac"
  reject grep -w -- -4 "$mac/ping.command" "$mac/traceroute.command"
  collect "$result"
  test -z "$(find "$result" \( -type f ! -perm 600 \) -o \( -type d ! -perm 700 \))"
  for name in dns http ping trace; do
    test "$(cat "$result/$name.pcap")" = pcap
    test -f "$result/$name.packets.txt"
  done
  reject collect "$result"
  test "$(cat "$result/dns.pcap")" = pcap
  MOCK_LOOKUP_EXIT=2 collect "$T/failed-command"
  test "$(cat "$T/failed-command/nslookup.exit")" = 2
  MOCK_CAPTURE_FAILURE=1 reject collect "$T/failed-capture"

  details() { awk -v from="$1" -v to="$2" 'BEGIN {RS=""} NR>=from && NR<=to {sub(/^[^\n]*\n/, ""); print}' fixtures/reference-output.txt; }
  details 3 4 > "$result/dns.capture.txt"
  { details 5 8; details 5 5 | sed 's/flags=SYN/flags=FIN,ACK/'; } > "$result/http.capture.txt"
  details 10 11 > "$result/ping.capture.txt"
  details 3 3 | sed '/\[DNS\]/,$d;s/53001 → 53/51001 → 33434/' > "$T/probe"
  { cat "$T/probe"; details 12 13; } > "$result/trace.capture.txt"
  judge() { "$JUDGE" "$result"; }
  judge
  echo 'tcp 0 0 192.168.0.5.52134 93.184.216.34.80 TIME_WAIT' > "$result/netstat.txt"
  judge
  TRACE_TARGET=1.1.1.1 reject judge
  DNS_TARGET=other.example reject judge
  MOCK_EMPTY_TSHARK=1 reject judge
  echo '[ERROR] dns: truncated header' > "$result/dns.capture.err"
  reject judge
  : > "$result/dns.capture.err"
  echo 'tcp 0 0 192.168.0.5:9999 93.184.216.34:80 TIME_WAIT' > "$result/netstat.txt"
  reject judge
  echo 'tcp 0 0 192.168.0.5:52134 93.184.216.34:80 ESTABLISHED' > "$result/netstat.txt"
  judge
  details 10 10 > "$result/ping.capture.txt"
  reject judge
  details 10 11 > "$result/ping.capture.txt"
  cat "$T/probe" > "$result/trace.capture.txt"
  reject judge
)

say '정적 검사 (OS 무관)'
try '공통  분석 수집 스크립트 문법' bash -n scripts/collect-analysis.sh

cargo build --locked --target-dir "$target_dir" --bin wirefish --example check_analysis || exit 1
rs_no_send() {
  local rc=0
  grep -nE 'libc::(send|sendto|sendmsg|sendmmsg)\(|\.(send_to|sendmsg)\(' ./src/*.rs || rc=$?
  test "$rc" -eq 1
}
rs_selfcheck() { "$RUST_BIN" >/dev/null; }
rs_invalid_count() {
  exits1_clean "$RUST_BIN" -i test0 -c 0 &&
  exits1_clean "$RUST_BIN" -i test0 -c -1
}
try '완료정의4  소켓 송신 호출 없음' rs_no_send
try '완료정의4  무인자 자체 점검' rs_selfcheck
try '잘못된 캡처 개수에 한 줄 오류 출력' rs_invalid_count
try '프레임 출력 및 pcap 대조' cargo test --locked --target-dir "$target_dir" --all-targets
try 'CLI 소스 500줄' test "$(cat src/{capture,parse,output,selfcheck}.rs | wc -l)" -le 500
# try의 조건문 안에서는 모의 검사의 set -e가 무시된다.
mock_analysis_check
try '분석 모의 수집·판정' test "$?" -eq 0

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
  local dir="$T/live"
  mkdir -p "$dir"

  say "실기 검증 — iface=$IFACE gw=${GW:-없음}"
  # 모든 캡처에 시간 제한. -s INT면 정상 종료해 통계까지 찍고,
  # --preserve-status가 timeout의 124 대신 wirefish의 종료 코드를 그대로 넘긴다.
  cap() { local s=$1; shift
    sudo "$timer" -s INT --preserve-status "$s" "$RUST_BIN" -i "$IFACE" "$@"; }

  c1() { local out
         cap 30 -c 50 -w "$dir/c1.pcap" > "$dir/c1.txt" &&
         awk '/^[0-9][0-9]:[0-9][0-9]:[0-9][0-9][.]/{n++} END {exit(n != 50)}' "$dir/c1.txt" &&
         grep -q '^captured 50 ' "$dir/c1.txt" &&
         out=$(tshark -r "$dir/c1.pcap") &&
         test "$(printf '%s\n' "$out" | wc -l)" -eq 50; }
  try "완료정의1  캡처 50개 = pcap 50개" c1

  # 필드 대조는 한 번 잡아 두 번 본다. 필터 없이, IPv4 비단편 트래픽으로.
  cap 30 -c 20 -v -w "$dir/f.pcap" > "$dir/f.txt"

  # ① /\[IPv4\]/의 대괄호가 Ethernet 줄의 (IPv4)를 걸러낸다. 빼면 대조가 조용히 깨진다.
  awk '/\[IPv4\]/ {gsub(/ttl=|proto=/, ""); print $2, $4, $5, $6}' "$dir/f.txt" > "$dir/mine"
  tshark -r "$dir/f.pcap" -Y 'eth.type == 0x0800' -T fields -E occurrence=f \
    -e ip.src -e ip.dst -e ip.ttl -e ip.proto | tr '\t' ' ' > "$dir/ref"
  compare "완료정의2①  IPv4 src·dst·ttl·proto" "$dir/mine" "$dir/ref"

  # ② 재조립을 끄고 최외곽 헤더만 본다(ICMP 안에 인용된 내부 헤더 제외).
  awk '/\[TCP\]/ {gsub(/seq=|ack=/, ""); print $2, $4, $5, $8}' "$dir/f.txt" > "$dir/mine"
  tshark -r "$dir/f.pcap" -o tcp.desegment_tcp_streams:FALSE \
    -Y 'eth.type == 0x0800 and ip.proto == 6 and ip.frag_offset == 0 and ip.flags.mf == 0' \
    -T fields -E occurrence=f -e tcp.srcport -e tcp.dstport -e tcp.seq_raw -e tcp.ack_raw | tr '\t' ' ' > "$dir/ref"
  compare "완료정의2②  TCP sport·dport·원본 seq·ack" "$dir/mine" "$dir/ref"

  # 종료 요약을 라벨로 읽는다(위치가 아니라). captured N | TCP n UDP n ICMP n ARP n other n
  # ARP는 캡처와 같은 sudo 안에서 만든다(아래 traffic 주석). arping은 20초 뒤 스스로 끝난다.
  c3() { sudo sh -c '[ -n "$2" ] && { sleep 0.2; arping -c 20 "$3" "$1" "$2"; } </dev/null >/dev/null 2>&1 &
           iface=$1; timer=$4; shift 4
           exec "$timer" -s INT --preserve-status 45 "$@" -i "$iface" -c 60' \
           sh "$IFACE" "$GW" "$arp_flag" "$timer" "$RUST_BIN" > "$dir/c3.txt" &&
         tail -1 "$dir/c3.txt" | awk '{for (i = 1; i < NF; i++) v[$i] = $(i + 1)}
           END {exit !(v["TCP"] > 0 && v["UDP"] > 0 && v["ICMP"] > 0 && v["ARP"] > 0)}'; }
  try "완료정의3  TCP·UDP·ICMP·ARP 네 카운터 모두 >0" c3

  say "필터 · 통계"
  cap 30 -p tcp -c 10 -w "$dir/ftr.pcap" > "$dir/ftr.txt"
  # 거른 것과 남긴 것을 함께 센다. 한쪽만 보면 캡처가 0건이어도 통과한다.
  TS='$1 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9][.]/'
  no_icmp() { awk "$TS"' && $6 == "ICMP" {n++} END {exit(n + 0 != 0)}' "$dir/ftr.txt"; }
  ten_tcp() { awk "$TS"' && $6 == "TCP"  {n++} END {exit(n + 0 != 10)}' "$dir/ftr.txt"; }
  pcap_ftr() { local bad_pkts
               test -s "$dir/ftr.pcap" && bad_pkts=$(tshark -r "$dir/ftr.pcap" -Y 'not tcp') && test -z "$bad_pkts"; }
  dns_seen() { cap 45 -c 40 -v > "$dir/dns.txt" && grep -q 'example.com' "$dir/dns.txt"; }
  counted()  { cap 20 -c 5 | tail -1 | grep -q '^captured 5 '; }
  try "필터  -p tcp 출력에 ICMP 없음" no_icmp
  try "필터  -p tcp 출력에 TCP 10개" ten_tcp
  try "필터  -w는 통과분만 기록" pcap_ftr
  try "통계  -v 출력에 DNS qname example.com" dns_seen
  try "통계  -c 5 종료 요약이 captured 5" counted

  say "장애 주입"
  sigint() { cap 5 > "$dir/int.txt" 2>"$dir/int.err" &&
             grep -q '^captured ' "$dir/int.txt"; }
  try "장애  -i nosuch0" exits1_clean sudo "$timer" 10 "$RUST_BIN" -i nosuch0
  try "장애  -w /nosuchdir/x.pcap (캡처 시작 전)" \
      exits1_clean sudo "$timer" 10 "$RUST_BIN" -i "$IFACE" -w /nosuchdir/x.pcap
  try "장애  Ctrl-C 후 통계 출력 + 종료 코드 0" sigint
  if [ "$(id -u)" -eq 0 ] || [ -r /dev/bpf0 ]; then meh "장애  비-root 권한 실패" '캡처 권한이 있다'
  else try "장애  비-root 권한 실패" exits1_clean "$timer" 10 "$RUST_BIN" -i "$IFACE"; fi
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

  run_live_suite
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
  analysis_checks() {
    ./scripts/collect-analysis.sh "$IFACE" "$T/analysis" && "$JUDGE" "$T/analysis"
  }
  try "명령어 출력·DNS 응답·HTTP 흐름·세션 상태·ping·traceroute" analysis_checks
fi

say "PASS $pass   FAIL $fail   SKIP $skip"
[ "$skip" -gt 0 ] && echo 'SKIP은 미확인이다. 실패가 아니니 사유를 보고 재실행한다.'
exit $((fail > 0))
