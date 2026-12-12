# 검증과 성능 측정 — wirefish

명령은 저장소 루트에서 실행한다.

## 오프라인 검사와 실기 검사

[검사 스크립트](../../scripts/verify.sh)는 오프라인에서 캡처 권한 없이 무인자 자체 점검, Rust 테스트(CLI·TUI), 5종 명령의 모의 수집·판정을 실행한다.

```bash
./scripts/verify.sh --offline
```

### 실기 검사

1. [CLI 안내](../api/README.md#cli-옵션)에 따라 Ethernet 인터페이스를 확인한다. 아래 예시의 `en0`을 해당 인터페이스로 바꾼다.
2. `tshark`·`wireshark`·`dig`·`curl`·`arping`·`ping`·`nslookup`·`netstat`·`traceroute`·`timeout`을 준비한다. macOS에서는 `ifconfig`·`route`·`arping -i`·(필요 시) `gtimeout`을, Linux에서는 `ip`와 iputils의 `arping`을 사용한다.
3. 일반 사용자 셸에서 `sudo -v && ./scripts/verify.sh en0`로 자동 판정을 실행한다(비-root 실패 검사를 위해 root로 직접 실행하지 않는다). 5종 자료는 [CLI 안내](../api/README.md#cli-옵션)에 따라 보존한다.
4. [실기 판정 기준](verification.md#실기-검사)에 따라 캡처 결과를 대조한다.

## 성능 측정

[Rust 벤치마크](../../tests/reference.rs)는 데모, UDP 64·512·1500바이트, DNS 질의와 A 레코드 1~4개를 담은 응답, 절단 입력을 차례로 처리한다. `WIREFISH_PCAP`을 지정하면 해당 Ethernet pcap만 처리한다. 원본 패킷은 저장소에 추가하지 않는다.

```sh
cargo test --release --locked packet_throughput -- --ignored --nocapture
WIREFISH_PCAP=capture.pcap cargo test --release --locked packet_throughput -- --ignored --nocapture
```

파싱·요약·상세별로 150ms 이상 예열한 뒤 각 150ms 이상 5회 측정해 처리량과 프레임당 CPU 시간의 중앙값을 출력한다. 지연은 별도로 2만 프레임을 재고 시계 읽기 비용을 차감한다. 최대 RSS는 한 프로세스에서 앞선 작업까지 포함한 누적 최댓값이다. 파일 읽기와 화면 출력은 측정에서 제외한다.

### 기존 비교 실험

[논문](wirefish-paper.pdf)과 [측정 기록](verification.md#처리량-비교)은 단일화 이전의 두 구현을 비교한 자료다. 당시 입력 생성, 교차 실행, JSON 재검산 절차는 [변경 전 검증 문서](https://github.com/wirefish/wirefish/blob/d6c45591cd2cb54f14dd3f2a4881f68d3587652a/docs/development/testing.md)에 보존되어 있다. 현재 벤치마크는 Rust 단독 측정용이며 입력 구성과 반복 조건이 다르다.

## 논문 빌드

한글은 Tectonic에서 제공하는 은바탕을, 영문은 Times New Roman을 사용한다. macOS 이외의 환경에서는 아래 경로를 Times New Roman 글꼴이 설치된 폴더로 바꾼다.

```bash
tectonic -Z search-path="/System/Library/Fonts/Supplemental" docs/development/wirefish-paper.tex
```
