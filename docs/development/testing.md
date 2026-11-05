# 검증과 성능 측정

명령은 저장소 루트에서 실행합니다.

## 오프라인 검사와 실기 검사

오프라인 검사는 캡처 권한 없이 두 구현과 TUI 자체 점검을 한 번에 실행한다(`--python`이나 `--rust`로 단일 구현만 실행할 수 있다). 실기 검사는 [실기 검사](01-verification.md#실기-검사) 도구를 준비한 뒤 일반 사용자 셸에서 실행한다.

```bash
./scripts/verify.sh --offline          # 오프라인 통합 검증
sudo -v && ./scripts/verify.sh en0     # 실기 검증
```

## 성능 비교

메모리 내 [성능 효율성](01-verification.md#성능-효율성-평가) 비교는 [benchmark.py](../../scripts/benchmark.py)로 JSON 결과를 생성한다. 시간대(`--tz`), 최소 프레임 수(`--frames`), 예열·최소 측정 시간(`--warmup-ms`, `--min-ms`), 추가 입력(`--pcap`), 반복 쌍(`--pairs`)을 옵션으로 지정한다.

```bash
mkdir -p analysis
python3 scripts/benchmark.py --frames 100000 > analysis/efficiency.json
python3 scripts/benchmark.py --frames 20000 --tz UTC0 > analysis/control-utc0.json
python3 scripts/benchmark.py --frames 20000 --tz UTC > analysis/control-utc.json
python3 scripts/benchmark.py --pcap sample.pcap --frames 100000 --pairs 10 > analysis/extended.json
```

## 논문 빌드

한글은 Tectonic에서 제공하는 은바탕을, 영문은 Times New Roman을 사용한다. macOS 이외의 환경에서는 아래 경로를 Times New Roman 글꼴이 설치된 폴더로 바꾼다.

```bash
tectonic -Z search-path="/System/Library/Fonts/Supplemental" docs/development/wirefish-paper.tex
```
