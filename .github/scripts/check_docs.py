#!/usr/bin/env python3
"""문서 표준 검사·동기화 도구.

  python3 .github/scripts/check_docs.py [저장소 경로]   # 구조, 링크, 공통 구간 검사
  python3 .github/scripts/check_docs.py --sync .        # 공통 구간 동기화
"""
import os
import re
import shutil
import sys
import unicodedata
from urllib.parse import unquote

START = "<!-- doc-standard:start — check_docs.py --sync로 동기화한다. 이 구간은 직접 고치지 않는다. -->"
END = "<!-- doc-standard:end -->"
MARK_RE = re.compile(r"<!-- doc-standard:start[^\n]*-->\n.*?<!-- doc-standard:end -->", re.S)

AGENTS_BLOCK = """\
작업 전 [요구사항]({FUNC_ENTRY})과 [기술 구조](docs/architecture/overview.md)를 순서대로 읽는다. 두 문서가 충돌하면 요구사항을 우선한다.

[문서 목차](docs/README.md)에서 작업에 필요한 자료를 찾고, 문서를 수정할 때는 [작성·관리 기준](docs/development/documentation.md)을 따른다."""

AGENT_SECTIONS = ("프로젝트 범위", "작업별 참고 문서", "변경 규칙", "실행과 검증", "완료 기준")
CATEGORIES = ("architecture", "development", "features", "api", "decisions", "operations")
README_BLOCK = "[프로젝트 문서 목차](docs/README.md)에서 설계, 개발과 검증, 기능, API, 설계 결정, 운영 자료를 찾을 수 있다."

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", ".runtime", ".pytest_cache", "build",
             ".gradle", ".next", "dist", "target", "site-packages", "__pycache__", ".idea"}
LINK_RE = re.compile(r"!?\[(?:[^\]\[]|\[[^\]]*\])*\]\(<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\)")
NAV_RE = re.compile(r"^\[[^\]]+\]\([^)#][^)]*\)(\s*·\s*\[[^\]]+\]\([^)]+\))+\s*$")
FILE_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\.md")
TOPICS = {
    "README.md": "문서 목차",
    "features/requirements.md": "요구사항",
    "architecture/overview.md": "기술 구조",
    "development/verification.md": "검증 기준",
    "development/documentation.md": "문서 작성과 관리",
    "operations/deploy.md": "배포 가이드",
    "decisions/README.md": "설계 결정",
}


def render(tpl, root):
    entry = "docs/features/requirements.md"
    if not os.path.isfile(os.path.join(root, entry)):
        entry = "docs/features/README.md"
    return tpl.replace("{FUNC_ENTRY}", entry)


def block(body):
    return f"{START}\n{body}\n{END}"


def md_files(root):
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(x for x in dn if x not in SKIP_DIRS)
        for f in sorted(fn):
            if f.endswith(".md"):
                yield os.path.join(dp, f)


def slug(text):
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text.strip()).lower()
    text = re.sub(r"<[^>]+>", "", text)
    out = []
    for ch in text:
        if ch == " ":
            out.append("-")
        elif ch in "-_" or unicodedata.category(ch)[0] in "LNM":
            out.append(ch)
    return "".join(out)


def body_lines(path):
    """코드 블록을 제외한 (줄 번호, 줄) 목록."""
    fence = None
    with open(path, encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh, 1):
            s = line.rstrip("\r\n")
            m = re.match(r"^\s*(```|~~~)", s)
            if m:
                fence = None if fence == m.group(1) else (fence or m.group(1))
                continue
            if fence is None:
                yield i, s


_anchor_cache = {}


def anchors(path):
    if path not in _anchor_cache:
        res, seen = set(), {}
        for _, s in body_lines(path):
            m = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", s)
            if m:
                base = slug(m.group(1))
                n = seen.get(base, 0)
                seen[base] = n + 1
                res.add(base if n == 0 else f"{base}-{n}")
            for a in re.findall(r"<a\s+(?:name|id)=\"([^\"]+)\"", s):
                res.add(a.lower())
        _anchor_cache[path] = res
    return _anchor_cache[path]


def check(root):
    root = os.path.abspath(root)
    errors = []
    rel = lambda p: os.path.relpath(p, root)
    docs_dir = os.path.join(root, "docs")

    # 1. 공통 구조와 문서 이름
    for name in ("docs/README.md", "docs/architecture/overview.md",
                 "docs/development/verification.md", "docs/development/documentation.md"):
        if not os.path.isfile(os.path.join(root, name)):
            errors.append(f"필수 문서 없음: {name}")
    if not os.path.isfile(os.path.join(docs_dir, "README.md")):
        return errors
    for name in sorted(os.listdir(docs_dir)):
        if not name.startswith(".") and name not in (*CATEGORIES, "README.md"):
            errors.append(f"docs/{name}: 주제별 폴더로 이동해야 한다")
    index = os.path.join(docs_dir, "README.md")
    entries = {target.removeprefix("./").split("/")[0]
               for _, line in body_lines(index) for target in LINK_RE.findall(line)}
    for cat in CATEGORIES:
        if cat not in entries:
            errors.append(f"docs/README.md: {cat} 분류 링크 없음")
        folder = os.path.join(docs_dir, cat)
        if not os.path.isdir(folder):
            errors.append(f"필수 폴더 없음: docs/{cat}")
            continue

    first = next(body_lines(index), (0, ""))[1]
    project = first.removeprefix("# 문서 목차 — ").strip()
    if not project or first != f"# 문서 목차 — {project}":
        errors.append("docs/README.md: 첫 제목은 '# 문서 목차 — 프로젝트명' 형식이어야 한다")
    for f in md_files(docs_dir):
        name = os.path.basename(f)
        if name != "README.md" and not FILE_RE.fullmatch(name):
            errors.append(f"{rel(f)}: 파일명은 순번 없이 영문 소문자와 하이픈으로 쓴다")
        path = os.path.relpath(f, docs_dir).replace(os.sep, "/")
        title = next(body_lines(f), (0, ""))[1]
        topic = TOPICS.get(path)
        if topic and title != f"# {topic} — {project}":
            errors.append(f"{rel(f)}: 첫 제목은 '# {topic} — {project}'이어야 한다")
        elif not topic and not re.fullmatch(r"# (?!\d+(?:[.)-]|\s))\S.* — " + re.escape(project), title):
            errors.append(f"{rel(f)}: 순번 없이 '# 문서 주제 — {project}' 형식으로 쓴다")

    # 2. 링크·앵커, 역참조 수집
    linked = set()
    for f in md_files(root):
        for i, s in body_lines(f):
            targets = LINK_RE.findall(s) + re.findall(r'<(?:img|a)\b[^>]*?\b(?:src|href)="([^"]+)"', s)
            for target in targets:
                if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
                    continue
                path, _, frag = target.partition("#")
                dest = os.path.normpath(os.path.join(os.path.dirname(f), unquote(path))) if path else f
                if path:
                    linked.add(dest)
                if not os.path.exists(dest):
                    errors.append(f"{rel(f)}:{i}: 없는 대상 {target}")
                elif frag and dest.endswith(".md") and unquote(frag).lower() not in anchors(dest):
                    errors.append(f"{rel(f)}:{i}: 없는 앵커 {target}")

    # 3. 등록되지 않은 문서
    for f in md_files(docs_dir):
        r = rel(f)
        if r.startswith(".github") or "/.github/" in f or os.path.basename(f) == "AGENTS.md":
            continue
        if f == os.path.join(root, "README.md"):
            continue
        if f not in linked:
            errors.append(f"{r}: 어느 문서에서도 링크하지 않는다(분류 목차나 관련 문서에 등록)")

    # 4. 기술 구조 절 순서
    arch = os.path.join(docs_dir, "architecture", "overview.md")
    if os.path.isfile(arch):
        h2 = [s[3:].strip() for _, s in body_lines(arch) if s.startswith("## ")]
        head = ["아키텍처와 경계", "소스 구조"]
        tail = "남은 작업과 리스크"
        for need in [*head, tail]:
            if need not in h2:
                errors.append(f"{rel(arch)}: '## {need}' 절이 없다")
        if h2[:2] != head or (h2 and h2[-1] != tail):
            errors.append(
                f"{rel(arch)}: 절 순서는 아키텍처와 경계 → 소스 구조 → (고유 기술 절) → 남은 작업과 리스크이다 (현재 {h2})"
            )

    # 5. 하단 탐색 줄 뒤의 제목
    for f in md_files(docs_dir):
        nav, seen_h2 = None, False
        for i, s in body_lines(f):
            if s.startswith("## "):
                seen_h2 = True
            if seen_h2 and NAV_RE.match(s):
                nav = i
            elif nav and re.match(r"^#{1,6}\s", s):
                errors.append(f"{rel(f)}:{i}: 하단 탐색 줄({nav}행) 뒤에 절이 있다")
                break

    # 6. 공통 구간
    for name, tpl in (("AGENTS.md", AGENTS_BLOCK), ("README.md", README_BLOCK)):
        p = os.path.join(root, name)
        if not os.path.isfile(p):
            errors.append(f"{name} 없음")
            continue
        text = open(p, encoding="utf-8").read().replace("\r\n", "\n")
        if name == "AGENTS.md":
            sections = [line[3:].strip() for _, line in body_lines(p) if line.startswith("## ")]
            # 프레임워크가 관리하는 추가 절은 허용한다.
            if [s for s in sections if s in AGENT_SECTIONS] != list(AGENT_SECTIONS):
                errors.append(f"{name}: 필수 절 순서는 {' → '.join(AGENT_SECTIONS)}이다")
        m = MARK_RE.search(text)
        if not m:
            errors.append(f"{name}: doc-standard 공통 구간이 없다")
        elif m.group(0) != block(render(tpl, root)):
            errors.append(f"{name}: 공통 구간이 원본과 다르다(check_docs.py --sync .)")
    return errors


def sync(root):
    root = os.path.abspath(root)
    if not os.path.isfile(os.path.join(root, "docs", "README.md")):
        sys.exit(f"{root}: docs/README.md 없음")
    for name, tpl in (("AGENTS.md", AGENTS_BLOCK), ("README.md", README_BLOCK)):
        p = os.path.join(root, name)
        raw = open(p, encoding="utf-8").read()
        crlf = "\r\n" in raw
        text = raw.replace("\r\n", "\n")
        if not MARK_RE.search(text):
            sys.exit(f"{p}: 공통 구간 표식이 없다. 표식을 먼저 넣는다.")
        new = MARK_RE.sub(lambda _: block(render(tpl, root)), text)
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write(new.replace("\n", "\r\n") if crlf else new)
    scripts = os.path.join(root, ".github", "scripts")
    os.makedirs(scripts, exist_ok=True)
    if os.path.abspath(__file__) != os.path.join(scripts, "check_docs.py"):
        shutil.copyfile(__file__, os.path.join(scripts, "check_docs.py"))
    print(f"동기화 {root}")


def main(argv):
    if argv and argv[0] == "--sync":
        for r in argv[1:]:
            sync(r)
        return 0
    roots = argv or ["."]
    failed = 0
    for r in roots:
        errs = check(r)
        label = os.path.abspath(r)
        print(f"{'FAIL' if errs else 'OK'} {label} ({len(errs)}건)")
        for e in errs:
            print(f"  - {e}")
        failed += bool(errs)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
