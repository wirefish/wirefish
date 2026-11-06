# CLI 입출력 — wirefish

Python과 Rust의 공통 인터페이스는 [기능 요구사항](../features/requirements.md#기능-요구사항)과 [출력 및 오류 처리](../features/requirements.md#출력과-오류-처리)를 따른다. [예시 출력](../../fixtures/reference-output.txt)에서 표시 형식을 확인할 수 있다.

요약 시각은 현지 시각으로 표시하며 밀리초보다 작은 단위는 버린다. 정확한 밀리초 경계값은 그대로 표시한다.

## CLI 옵션

모든 명령은 저장소 루트에서 실행한다. Ethernet 인터페이스는 macOS에서 `route -n get default`, Linux에서 `ip -br link`로 확인해 예시의 `en0`을 바꾸며, 권한과 지원 범위는 [실행 환경과 제약](../features/requirements.md#실행-환경과-제약)을 따른다.

Python(`python3 python/src/capture.py`)과 Rust(`./rust/target/release/wirefish`)는 동일한 CLI 옵션을 지원한다.

```bash
sudo python3 python/src/capture.py -i en0 -c 50 -v -w capture.pcap
sudo ./rust/target/release/wirefish -i en0 -p tcp --port 80 -c 20
```

| 옵션 | 의미 |
| --- | --- |
| `-i` | 캡처 인터페이스(생략 시 자체 점검) |
| `-c` | 필터 통과 패킷 수 제한 |
| `-p` | 프로토콜 필터(`tcp`·`udp`·`icmp`·`arp`) |
| `--host` | 주소 필터([필터 규칙](../features/requirements.md#기능-요구사항)) |
| `--port` | 포트 필터(실시간 캡처 생략 시 SSH 22 제외) |
| `-v` | 계층별 상세 출력([출력 규칙](../features/requirements.md#출력과-오류-처리)) |
| `-w` | 필터 통과 패킷을 새 pcap 파일에 저장한다. 소유자만 읽고 쓸 수 있도록 생성하며 기존 파일과 심볼릭 링크는 거부한다. |

네트워크 명령 5종의 출력과 캡처·pcap은 [collect-analysis.sh](../../scripts/collect-analysis.sh)로 소유자만 접근할 수 있는 새 디렉터리에 일괄 수집하며, 수집 대상은 스크립트의 환경변수로 지정한다.

```bash
./scripts/collect-analysis.sh python en0 /tmp/wirefish-python-01
./scripts/collect-analysis.sh rust en0 /tmp/wirefish-rust-01
```

## TUI 모드

3-패널 TUI는 `tui` 하위 명령으로 실행하며, 동작과 제약은 [TUI 구조](../architecture/overview.md#tui-구조)를 따른다.

```bash
# Rust는 ./rust/target/release/wirefish tui ... 로 동일하게 실행한다
python3 python/src/capture.py tui                                  # 샘플 데모
python3 python/src/capture.py tui -r capture.pcap                  # 오프라인 pcap 분석
sudo python3 python/src/capture.py tui -i en0 -p tcp -w out.pcap   # 실시간 캡처 + 저장
```

| 키 | 동작 |
| --- | --- |
| `↑`/`↓`, `j`/`k`, `PgUp`/`PgDn`, `g`/`G` | 활성 패널 이동·스크롤 |
| `Tab` / `1`·`2`·`3` | 목록·계층별 상세·Hex/ASCII 패널 포커스 전환 |
| `/` | 화면 내 검색·프로토콜 필터 입력(`Esc` 취소, 빈 입력 해제) |
| `Space` | 실시간 캡처 일시정지·재개 |
| `f` | 최신 패킷 자동 추적(Follow) 토글 |
| `?` / `q` | 단축키 도움말 토글 / 종료(통계 출력) |
