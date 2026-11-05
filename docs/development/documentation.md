# 문서 작성과 관리 — wirefish

[문서 목차](../README.md)에서 원문을 찾아 수정한다. 공통 작성 기준은 통합 작업공간의 `schema/README.md`와 `schema/docs-structure.md`에 있다.

루트에서 `mise run docs`를 실행한다. [검사 스크립트](../../.github/scripts/check_docs.py)가 관리하는 `doc-standard` 구간은 원본 수정 후 `mise run docs -- --sync .`로 갱신한다.
