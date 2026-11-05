# wirefish 작업 지침

## 프로젝트 범위

Ethernet 프레임을 해석하는 수신 전용 CLI·TUI를 Python과 Rust로 제공한다.

## 작업별 참고 문서

<!-- doc-standard:start — check_docs.py --sync로 동기화한다. 이 구간은 직접 고치지 않는다. -->
작업 전 [요구사항](docs/features/01-requirements.md)과 [기술 구조](docs/architecture/01-architecture.md)를 순서대로 읽는다. 두 문서가 충돌하면 요구사항을 우선한다.

[문서 목차](docs/README.md)에서 작업에 필요한 자료를 찾고, 문서를 수정할 때는 [작성·관리 기준](docs/development/documentation.md)을 따른다.
<!-- doc-standard:end -->

구현 간 호환성은 [CLI 입출력](docs/api/README.md), 모듈 경계는 [소스 구조](docs/architecture/01-architecture.md#소스-구조)를 확인한다.

## 변경 규칙

- 동작을 바꿀 때는 관련 명세를 먼저 갱신하고 테스트를 함께 수정한다.
- 두 구현에 공통 계약과 구조적 제약을 함께 적용한다. 별도 작업 현황 파일(`tasks.md` 등)은 두지 않는다.

## 실행과 검증

루트에서 `mise tasks`로 [작업 목록](mise.toml)을 확인하고 `mise run check`로 기본 검사를 실행한다.

[시작하기](README.md#시작하기)와 [테스트](README.md#테스트)를 기준으로 변경 범위에 맞게 검증한다.

루트에서 `./scripts/verify.sh --offline`으로 두 구현과 TUI를 검사한다. 구현별 검사와 비교 방법은 [검증 절차](docs/development/testing.md)를 따른다.

문서 변경 후 루트에서 `mise run docs`로 링크·제목·등록 여부를 확인한다.

## 완료 기준

오프라인 검사와 실제 환경에서 확인한 범위를 [판정 기준](docs/development/01-verification.md)에 따라 구분한다. 실행한 검사와 결과, 확인하지 못한 항목을 보고한다.
