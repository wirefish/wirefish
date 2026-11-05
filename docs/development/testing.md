# 검증과 성능 측정 — wirefish

명령은 저장소 루트에서 실행한다.

## 오프라인 검사와 실기 검사

[검사 스크립트](../../scripts/verify.sh)는 오프라인에서 캡처 권한 없이 두 구현과 TUI 자체 점검을 한 번에 실행한다(`--python`이나 `--rust`로 단일 구현만 실행할 수 있다).

```bash
./scripts/verify.sh --offline
```

### 실기 검사

1. [CLI 안내](../api/README.md#cli-옵션)에 따라 Ethernet 인터페이스를 확인한다. 아래 예시의 `en0`을 해당 인터페이스로 바꾼다.
2. `tshark`·`wireshark`·`dig`·`curl`·`arping`·`ping`·`nslookup`·`netstat`·`traceroute`·`timeout`을 준비한다. macOS에서는 `ifconfig`·`route`·`arping -i`·(필요 시) `gtimeout`을, Linux에서는 `ip`와 iputils의 `arping`을 사용한다.
3. 일반 사용자 셸에서 `sudo -v && ./scripts/verify.sh en0`로 자동 판정을 실행한다(비-root 실패 검사를 위해 root로 직접 실행하지 않는다). 5종 자료는 [CLI 안내](../api/README.md#cli-옵션)에 따라 보존한다.
4. [실기 판정 기준](verification.md#실기-검사)에 따라 캡처 결과를 대조한다.

## 성능 비교

[벤치마크](../../scripts/benchmark.py)는 저장소 루트에서 실행한다. Python 버전과 Rust release 빌드 환경을 먼저 확인한다. 다음 명령은 임시 폴더에 새 결과를 남긴다.

```bash
python3 -V
rustc -Vv
out=$(mktemp -d)
python3 scripts/benchmark.py --frames 100000 --latency-frames 20000 > "$out/synthetic.json"
python3 scripts/report.py "$out/synthetic.json"
```

### 논문 실험 재현

공개 [Wireshark SampleCaptures](https://wiki.wireshark.org/SampleCaptures)의 HTTP 요청·응답 예제를 별도 입력으로 추가한다. 아래 두 실행은 같은 장비에서 같은 전원을 유지하며 순서대로 수행한다. macOS에서는 입력별 측정 직후 전원 공급원이 시작 시점과 달라지면 중단한다. 잠자기나 전원 전환이 있었다면 두 실행을 다시 수행한다. 논문 측정에서는 macOS의 `caffeinate -i`로 실행 중 자동 잠자기를 방지했다. Linux에서는 해당 접두어를 생략한다. 다운로드 뒤 해시가 맞지 않으면 중단한다.

```bash
out=$(mktemp -d)
curl -fsSL https://wiki.wireshark.org/uploads/27707187aeb30df68e70c8fb9d614981/http.cap -o "$out/http.cap" &&
echo "25a72bdf10339f2c29916920c8b9501d294923108de8f29b19aba7cc001ab60d  $out/http.cap" | shasum -a 256 -c - &&
caffeinate -i python3 scripts/benchmark.py --frames 100000 --latency-frames 20000 --pcap "$out/http.cap" > "$out/efficiency.json" &&
caffeinate -i python3 scripts/benchmark.py --frames 100000 --latency-frames 20000 --demo-only --tz UTC0 > "$out/control-utc0.json"
```

[집계 스크립트](../../scripts/report.py)는 회차별 측정값으로 통계를 다시 계산한다. 반복 수나 최소 시간, 저장된 통계가 다르면 실패한다. 다음 명령은 배포 자료를 재검산하며 측정을 다시 수행하지 않는다.

```bash
python3 scripts/report.py docs/development/measurements/efficiency.json
python3 scripts/report.py docs/development/measurements/control-utc0.json
```

- 기본값은 12쌍, 예열 150ms, 최소 측정 시간 150ms, 시간대 UTC다. 옵션은 `python3 scripts/benchmark.py --help`로 확인한다. 6의 배수로 반복해야 작업 순서가 모두 같은 횟수로 나타난다. 6쌍 미만이면 신뢰구간을 생략한다.
- `--frames`는 처리량 측정의 최소 프레임 수다. 지연 측정은 `--latency-frames`를 전체 입력 회전 단위로 올림하고 처리량 측정 횟수 이내에서 실행한다.
- `git_head`와 `git_dirty`는 실행 당시 기준 커밋과 추적 파일 변경 여부다. 변경된 작업 트리에서는 `source_sha256`으로 측정에 쓰인 코드와 고정 입력을 확인한다. 입력별 `sha256`은 밀리초 시각과 길이, 프레임을 합친 워커 입력의 해시다.
- [검증 기준](verification.md#처리량-비교)에 따라 시간, 자원 사용량, 용량을 구분한다. 캡처 원본과 개인 트래픽은 저장소에 추가하지 않는다.

## 논문 빌드

한글은 Tectonic에서 제공하는 은바탕을, 영문은 Times New Roman을 사용한다. macOS 이외의 환경에서는 아래 경로를 Times New Roman 글꼴이 설치된 폴더로 바꾼다.

```bash
tectonic -Z search-path="/System/Library/Fonts/Supplemental" docs/development/wirefish-paper.tex
```
