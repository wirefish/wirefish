# wirefish

<img src="docs/features/assets/icon.png" alt="wirefish icon" width="96" />

## 소개

wirefish는 Ethernet 프레임을 계층별로 해석하는 수신 전용 CLI·TUI 도구입니다. Python과 Rust 구현의 출력과 실행 성능을 비교할 수 있습니다.

[시작하기](#시작하기) · [사용 방법](#사용-방법) · [테스트](#테스트) · [관련 문서](#관련-문서)

### 핵심 기능

프레임 목록, 계층별 상세 정보와 원본 바이트를 함께 확인합니다.

![wirefish 핵심 기능](docs/features/assets/key-features.svg)

### 주요 화면

[예시 출력](fixtures/reference-output.txt) · [TUI 조작 방법](docs/api/README.md#tui-모드)

## 기술 스택

| 구분 | Python (`python/`) | Rust (`rust/`) |
| --- | --- | --- |
| 런타임·빌드 | Python 3.13.18 (외부 패키지 없음) | Rust stable · Cargo |
| 실시간 캡처 | `fcntl`/`ioctl` BPF · `socket` `AF_PACKET` | `libc` BPF · `AF_PACKET` |
| 선택 TUI | 표준 라이브러리 `curses` | `crossterm` |
| CLI 인자·시각 | 표준 라이브러리 `argparse` · `time` | `clap` · `chrono` |

### 아키텍처

Python과 Rust 구현이 같은 입력과 출력 규칙을 따릅니다. [설계 문서](docs/architecture/01-architecture.md) · [구조도](docs/architecture/assets/architecture.svg)

## 시작하기

저장소 루트에서 `mise install`을 실행합니다. [작업 목록](mise.toml)은 `mise tasks`로 확인하고 기본 검사는 `mise run check`로 실행합니다. 이 검사는 네트워크 실기 단계를 건너뜁니다.

### 사전 요구사항

[Python 3.13.18](.python-version) 또는 Rust stable과 Cargo를 준비합니다. 자체 점검에는 캡처 권한이 필요하지 않습니다.

### 설치 및 실행

저장소 루트에서 사용할 구현을 선택해 자체 점검을 실행합니다.

```bash
# Python
uv run --isolated python python/src/capture.py              # 자체 점검

# Rust (첫 빌드 시 크레이트 다운로드 필요)
cargo build --manifest-path rust/Cargo.toml --release --locked
./rust/target/release/wirefish             # 자체 점검
```

## 사용 방법

기본 예제의 요청과 응답을 [기준 출력](fixtures/reference-output.txt)과 대조합니다. 지원 환경과 실제 인터페이스 사용 조건은 [실행 환경과 제약](docs/features/01-requirements.md#실행-환경과-제약), 옵션은 [CLI 안내](docs/api/README.md#cli-옵션)에서 확인합니다.

## 테스트

두 구현과 TUI를 오프라인으로 검사합니다. 한 구현만 검사할 때는 `--python` 또는 `--rust`를 추가합니다.

```sh
./scripts/verify.sh --offline
```

[검증 절차와 성능 비교](docs/development/testing.md) · [판정 기준](docs/development/01-verification.md)

## 관련 문서

<!-- doc-standard:start — check_docs.py --sync로 동기화한다. 이 구간은 직접 고치지 않는다. -->
[프로젝트 문서 목차](docs/README.md)에서 설계, 개발과 검증, 기능, API, 설계 결정, 운영 자료를 찾을 수 있다.
<!-- doc-standard:end -->

[작업 지침](AGENTS.md) · [요구사항](docs/features/01-requirements.md) · [논문](docs/development/wirefish-paper.pdf) · [원고](docs/development/wirefish-paper.tex)
