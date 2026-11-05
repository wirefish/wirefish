# 요구사항 — wirefish

## 개요

wirefish는 네트워크 명령의 결과를 Ethernet 프레임과 연결해 통신 장애 원인을 좁힌다. 동일한 기능·출력 계약을 따르는 Python과 Rust 두 구현을 함께 관리하며, 두 구현의 [성능 효율성](../development/verification.md#성능-효율성-평가)을 동일 조건에서 비교한다.

## 범위

- 물리 신호, IPv6, GUI, 송신·주입·변조·재전송, IP 단편·TCP 스트림 재조립, 체크섬 검증, 무차별 모드, 페이로드 시그니처 식별은 제외한다.
- IPv4 단편은 IPv4까지, TCP DNS는 TCP까지만 분석하며 체크섬은 원본 정수로 보존한다.

## 실행 환경과 제약

- `libpcap` 없이 원시 프레임을 직접 수신·파싱하며, `Wireshark`·`tcpdump`·`tshark`는 외부 검증에만 사용한다.
- macOS를 주 지원 환경으로 삼고 Linux에서도 동일한 CLI·TUI를 제공한다. 실시간 수신에는 macOS BPF 읽기 권한 또는 Linux root/`CAP_NET_RAW`가 필요하며, 오프라인 기능(자체 점검·데모·pcap 읽기)에는 권한이 필요 없다.
- Ethernet 프레임을 제공하는 인터페이스만 지원하며 `lo0`과 `utun`은 제외한다.
- Python 구현은 3.13.18에서 개발·검증하며 Python 3.10 이상과 호환되는 표준 라이브러리만 사용한다. Rust 구현은 Python 실행 환경 없이 독립 동작한다.
- 각 구현의 CLI 핵심 4파일은 총 500줄 이하로 유지하고 선택 TUI는 분리한다.
- 빌드·실행 산출물은 저장소에 포함하지 않으며, 배포용 논문 PDF와 비식별 벤치마크 측정 JSON은 원고와 함께 관리한다. 캡처 원본과 패킷 내용은 포함하지 않는다.

## 기능 요구사항

- 프레임을 실시간 수신해 `Ethernet → IPv4·ARP → TCP·UDP·ICMP` 순으로 파싱하고 포트 기반으로 HTTP·DNS를 요약한다.
- 프로토콜·주소·포트로 필터링한다. `--host`는 IPv4·ARP·ICMP Type 3/11 인용 IPv4 주소를, `--port`는 TCP·UDP·ICMP 인용 포트를 대조하며 실시간 캡처에서 `--port`를 생략하면 SSH(22번)를 제외한다.
- 화면 출력, pcap 저장(`-w`), 수량 제한(`-c`), 종료 시 프로토콜별 통계는 동일한 필터 통과분만 사용한다.
- 선택 TUI는 Wireshark 스타일 3-패널(패킷 목록·계층별 상세·Hex/ASCII)로 실시간 캡처(`-i`), pcap 읽기(`-r`), 샘플 데모를 제공하며 CLI의 필터·통계·pcap 저장 계약을 공유한다.

## 출력과 오류 처리

- 기본 출력은 패킷당 1줄이며, `-v`는 계층별 들여쓰기(IPv4 `id`, TCP 원본 `seq`·`ack`, ICMP `type`·`code`·`csum`·Echo `id`/`seq`·`[Quoted]` 인용 IPv4/TCP/UDP, DNS UDP 전체 hex 포함)를 출력한다.
- 패킷·통계는 `stdout`, 안내·오류는 `stderr`로 분리하며 `Ctrl-C` 시 통계를 출력한 뒤 종료한다.
- 비어 있지 않은 페이로드는 목적지 포트 우선으로 다음 규칙에 따라 출력한다.
  - TCP 80·8080은 HTTP 첫 줄, TCP 443은 암호화 표시를 출력한다.
  - UDP 53은 DNS 첫 질문(이름·타입·flags)과 응답 IN/A 주소 목록을 출력한다(이름·고정 헤더·길이를 검증하며 비-A 레코드는 길이만큼 건너뛴다).
  - 그 외(ICMP 8B 헤더 이후 데이터 포함)는 16B hex를 출력한다.
- 손상된 프레임도 필터를 통과하면 완성된 계층까지 출력·저장·집계하고 원인을 `stderr`에 한 줄로 기록한 뒤 계속 진행한다(DNS 오류는 질문과 응답을 구분한다).
- 치명적 실행 오류는 한 줄을 출력하고 코드 1로 종료한다.

## 오프라인 성능 비교

- 동일 입력의 요약·상세·오류를 먼저 대조하고 두 구현의 모드별 프레임 수를 맞춘다. 지정한 최소 측정 시간에 미달한 결과는 채택하지 않는다.
- 합성 DNS 응답에 A 레코드 1~4개를 모두 포함하고, 별도 pcap 결과는 합성 입력과 구분한다.
- 처리량 쌍 비율의 중앙값과 신뢰구간, CPU 시간, 프로세스 기준·최대 RSS와 회차별 증가량을 보고한다. 측정 환경, 소스 식별 정보, 입력 해시와 회차별 원자료를 남긴다.

## 완료 기준

[verify.sh](../../scripts/verify.sh), [collect-analysis.sh](../../scripts/collect-analysis.sh), Wireshark 대조로 두 구현 모두 다음을 검증한다([검증 전략](../development/verification.md#검증-전략)).

1. 화면 캡처와 pcap 저장 패킷 수가 각 50개로 일치한다.
2. `-v`의 IPv4·TCP 필드가 `tshark -T fields`와 일치한다.
3. `ping`·`curl`·`dig`·`arping` 트래픽을 ICMP·TCP·UDP·ARP로 분류하고 필터·통계·장애 주입 4종을 통과한다.
4. 무인자 자체 점검이 통과하고 소켓 송신 호출이 없다.
5. macOS와 Linux에서 명령 5종(`nslookup`·`curl`·`netstat -an`·`ping`·`traceroute`)의 출력과 캡처·pcap을 수집해 연동 동작을 확인한다.
6. 자체 `-v` 출력과 저장 `.pcap`을 Wireshark와 대조해 일치함을 확인한다.

[문서 목차](../README.md) · [기술 구조](../architecture/overview.md) · [검증 기준](../development/verification.md)
