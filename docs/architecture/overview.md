# 기술 구조 — wirefish

[요구사항](../features/requirements.md)을 구현하는 Python·Rust 공통 아키텍처와 모듈 경계를 정의한다.

## 아키텍처와 경계

- **수신 경계**: macOS는 BPF 모듈([Python](../../python/src/bpf.py), [Rust](../../rust/src/bpf.rs))이 읽기 전용 장치를 열어 링크 유형을 확인하고, 배치 버퍼에서 각 레코드의 헤더·캡처 길이를 검사하며 4바이트 정렬 패딩을 건너뛴다. 경계가 깨지면 수신을 중단한다. Linux는 `AF_PACKET/SOCK_RAW`로 프레임을 한 건씩 받는다.
- **파이프라인과 자원 정리**: 두 경로 모두 Ethernet 프레임을 단일 파서·필터 파이프라인으로 전달한다. 저장 경로 오류는 장치를 열기 전에 검사하며, 종료 시 소켓과 파일을 정리한다(Python `ExitStack`, Rust RAII).
- **시각과 버퍼 오류 구분**: macOS는 BPF 헤더의 수신 시각을, Linux는 소켓 읽기 직후 시각을 기록한다. macOS는 128 KiB 버퍼를 요청해 커널 반환 크기로 읽으며, 캡처 길이가 원본 길이와 다르면 저장하지 않고 오류를 반환한다(온전한 레코드 내부 헤더 손상은 [요구사항](../features/requirements.md#출력과-오류-처리)에 따라 보존하고 계속 처리한다).

## 소스 구조

표의 `(핵심)` 4파일이 [500줄 상한](../features/requirements.md#실행-환경과-제약) 대상이며, 두 구현은 `fixtures/`와 `scripts/`를 공유한다.

| 구성 요소 | Python | Rust | 책임 |
| --- | --- | --- | --- |
| 캡처(핵심) | [capture.py](../../python/src/capture.py) | [capture.rs](../../rust/src/capture.rs) | CLI·TUI 인자 처리, 소켓 수신, pcap 저장 |
| 파싱(핵심) | [parse.py](../../python/src/parse.py) | [parse.rs](../../rust/src/parse.rs) | 계층별 헤더·길이·DNS 경계 검증 |
| 결과 처리(핵심) | [output.py](../../python/src/output.py) | [output.rs](../../rust/src/output.rs) | 필터, 요약·상세 출력, 5범주 통계 집계 |
| 자체 점검(핵심) | [selfcheck.py](../../python/src/selfcheck.py) | [selfcheck.rs](../../rust/src/selfcheck.rs) | [demo.hex](../../fixtures/demo.hex) 및 절단 입력 점검 |
| BPF 수신 | [bpf.py](../../python/src/bpf.py) | [bpf.rs](../../rust/src/bpf.rs) | macOS BPF 장치 열기, 링크 확인, 배치 분할 |
| 선택 TUI | [tui.py](../../python/src/tui.py) | [tui.rs](../../rust/src/tui.rs) | 3-패널 화면과 입력 소스 관리 |
| 단위 테스트 | [test_parser.py](../../python/tests/test_parser.py) | [reference.rs](../../rust/tests/reference.rs) | 경계 조건과 [기준 출력](../../fixtures/reference-output.txt) 대조 |
| 처리량 측정 | [benchmark_worker.py](../../python/tests/benchmark_worker.py) | [reference.rs](../../rust/tests/reference.rs) | [benchmark.py](../../scripts/benchmark.py)의 출력 대조·교차 실행 |

[report.py](../../scripts/report.py)는 측정 JSON을 [benchmark.py](../../scripts/benchmark.py)의 집계 함수로 다시 계산해 저장된 통계와 대조한다.

공통 스크립트는 [verify.sh](../../scripts/verify.sh)(통합 검증), [collect-analysis.sh](../../scripts/collect-analysis.sh)(5종 명령 수집), [benchmark.py](../../scripts/benchmark.py)(처리량 비교)다.

### 파싱과 출력

- 기본 CLI와 TUI 목록은 요약·필터·통계에 필요한 정보만 생성하고, 상세 문자열과 DNS 전체 hex는 `-v` 또는 TUI 행 열람 시 생성한다. Python은 `parse(frame, detail=False)`에서 `memoryview`와 오프셋을 넘기고, Rust는 `parse::<DETAIL>(frame)`으로 컴파일 타임 분기한다.
- MAC 주소는 콜론 구분 16진수로 출력한다. ICMP 인용 IPv4에서는 `src`·`dst`·`ttl`·`proto`·`id`와 인용 TCP·UDP 포트를 읽어 `traceroute` 중간 홉 응답이 필터에서 유지되도록 한다. 상세 출력 필드 위치는 [verify.sh](../../scripts/verify.sh)의 대조 규칙과 호환되어야 한다.

### TUI 구조

- 오프라인 분석(`-r`)과 데모(`--demo`, 인자 생략 시 [demo.hex](../../fixtures/demo.hex))에서는 SSH 제외 없이 전체 패킷을 표시한다.
- 실시간 수신은 백그라운드 스레드와 큐(채널)로 UI 갱신과 분리하며, 종료 시 대기 항목을 모두 비워 pcap과 통계 수량을 일치시킨다.
- 오프라인 입력은 리틀·빅 엔디언과 µs·ns 타임스탬프를 지원하는 Ethernet `.pcap`이며, 저장 전 입출력 파일 동일 여부를 검사한다.
- 행 수 상한 없이 원본 프레임과 목록 요약만 보관하며 검색은 목록 문자열만 대조한다. 상세 패널은 행을 처음 열 때 원본을 다시 파싱해 캐시한다. 조작 키는 [TUI 안내](../api/README.md#tui-모드)에 있다.

## 남은 작업과 리스크

미완료 항목의 대기 이유와 재개 조건은 [성능 효율성 평가](../development/verification.md#성능-효율성-평가)와 [결과 판정](../development/verification.md#결과-판정)에서 관리한다.

| 위험 요인 | 대응 방향 |
| --- | --- |
| OS별 수신·시각 기록 차이 | 동일 장치 내 요청·응답을 짝짓고 OS별로 성능을 분리 비교한다. |
| 장시간 TUI 메모리 증가 | 장시간 수신 시 `-c`로 수량을 제한한다. |
| 권한·단편·라우터 차단으로 인한 실기 불일치 | [실기 검사](../development/verification.md#실기-검사) 절차로 대조하고 실패 프레임은 자체 점검에 추가한다. |

참고: [RFC 791](https://datatracker.ietf.org/doc/html/rfc791) · [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html) · [tshark](https://www.wireshark.org/docs/man-pages/tshark.html)

[문서 목차](../README.md) · [요구사항](../features/requirements.md) · [검증 기준](../development/verification.md)
