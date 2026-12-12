# wirefish

<img src="docs/features/assets/icon.png" alt="wirefish icon" width="96" />

## 소개

wirefish는 Ethernet 프레임을 계층별로 해석하는 Rust 기반 수신 전용 CLI·TUI입니다.

[시작하기](#시작하기) · [사용 방법](#사용-방법) · [테스트](#테스트) · [관련 문서](#관련-문서)

### 핵심 기능

- macOS와 Linux에서 이더넷 프레임을 실시간으로 수신하거나 pcap 파일을 읽습니다.
- 프로토콜·호스트·포트로 필터링하고 통과한 프레임을 pcap으로 저장합니다.
- CLI에서 요약과 통계를 보고 TUI에서 프레임 목록, 계층별 상세 정보와 원본 바이트를 함께 확인합니다.

[상세 요구사항](docs/features/requirements.md)

### 주요 화면

[예시 출력](fixtures/reference-output.txt) · [TUI 조작 방법](docs/api/README.md#tui-모드)

## 기술 스택

Rust stable과 Cargo로 빌드합니다. 실시간 캡처는 `libc`로 macOS BPF 또는 Linux `AF_PACKET`을 사용합니다. 인자 처리는 `clap`, TUI는 `crossterm`이 담당합니다.

### 아키텍처

CLI와 TUI는 같은 파서와 필터를 사용합니다. [기술 구조](docs/architecture/overview.md)

## 시작하기

### 사전 요구사항

macOS 또는 Linux에서 Rust stable과 Cargo를 준비합니다. 첫 빌드에는 크레이트 다운로드가 필요합니다. 자체 점검과 데모는 캡처 권한 없이 실행할 수 있습니다.

### 설치 및 실행

저장소 루트에서 다음 명령을 실행합니다. 성공하면 `wirefish 자체 점검 통과`가 표시됩니다.

```sh
cargo build --release --locked --target-dir target
./target/release/wirefish
```

## 사용 방법

`./target/release/wirefish tui`로 데모를 열고 `q`로 종료합니다. `./target/release/wirefish tui -r capture.pcap`으로 저장된 Ethernet pcap을 읽을 수 있습니다.

기본 예제의 요청과 응답을 [기준 출력](fixtures/reference-output.txt)과 대조합니다. 지원 환경과 실제 인터페이스 사용 조건은 [실행 환경과 제약](docs/features/requirements.md#실행-환경과-제약), 옵션은 [CLI 안내](docs/api/README.md#cli-옵션)에서 확인합니다.

## 테스트

CLI와 TUI를 오프라인으로 검사합니다. [mise 작업](mise.toml)을 사용하는 경우 `mise run check`로 문서 검사까지 실행할 수 있습니다.

```sh
./scripts/verify.sh --offline
```

[검증 절차와 성능 측정](docs/development/testing.md) · [검증 기준](docs/development/verification.md)

## 관련 문서

<!-- doc-standard:start — 동기화 명령은 mise run docs -- --sync . 이다. 이 구간은 직접 고치지 않는다. -->
[프로젝트 문서 목차](docs/README.md)에서 설계, 개발과 검증, 기능, API, 설계 결정, 운영 자료를 찾을 수 있다.
<!-- doc-standard:end -->

[작업 지침](AGENTS.md) · [요구사항](docs/features/requirements.md) · [기존 비교 논문](docs/development/wirefish-paper.pdf) · [원고](docs/development/wirefish-paper.tex)
