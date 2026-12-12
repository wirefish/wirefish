use std::{
    collections::HashSet,
    env, fs, io,
    path::{Path, PathBuf},
};

const START: &str = "<!-- doc-standard:start";
const END: &str = "<!-- doc-standard:end -->";
const AGENTS: &str = "작업 전 [요구사항](docs/features/requirements.md)과 [기술 구조](docs/architecture/overview.md)를 순서대로 읽는다. 두 문서가 충돌하면 요구사항을 우선한다.

[문서 목차](docs/README.md)에서 작업에 필요한 자료를 찾고, 문서를 수정할 때는 [작성·관리 기준](docs/development/documentation.md)을 따른다.";
const README: &str = "[프로젝트 문서 목차](docs/README.md)에서 설계, 개발과 검증, 기능, API, 설계 결정, 운영 자료를 찾을 수 있다.";

fn markdown(dir: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        let kind = item.file_type()?;
        if kind.is_dir() {
            if !matches!(
                item.file_name().to_str(),
                Some(".git" | "target" | "analysis" | "node_modules" | "build" | "dist")
            ) {
                markdown(&path, files)?;
            }
        } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "md") {
            files.push(path);
        }
    }
    Ok(())
}

fn body(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut fence = None;
    text.lines().enumerate().filter(move |(_, line)| {
        let start = line.trim_start().get(..3);
        if matches!(start, Some("```" | "~~~")) {
            if fence.is_none() {
                fence = start;
            } else if fence == start {
                fence = None;
            }
            return false;
        }
        fence.is_none()
    })
}

fn targets(line: &str) -> impl Iterator<Item = &str> {
    let links = line
        .split("](")
        .skip(1)
        .filter_map(|s| s.split_once(')'))
        .filter_map(|(s, _)| s.split_whitespace().next())
        .map(|s| s.trim_matches(['<', '>']));
    let html = ["src=\"", "href=\""].into_iter().flat_map(move |attr| {
        line.split(attr)
            .skip(1)
            .filter_map(|s| s.split_once('"').map(|(s, _)| s))
    });
    links.chain(html).filter(|s| !s.contains(':'))
}

fn unquote(mut text: &str) -> io::Result<String> {
    let mut bytes = Vec::new();
    while let Some((prefix, rest)) = text.split_once('%') {
        bytes.extend_from_slice(prefix.as_bytes());
        if let Some(hex) = rest.get(..2)
            && let Ok(value) = u8::from_str_radix(hex, 16)
        {
            bytes.push(value);
            text = &rest[2..];
        } else {
            bytes.push(b'%');
            text = rest;
        }
    }
    bytes.extend_from_slice(text.as_bytes());
    String::from_utf8(bytes).map_err(io::Error::other)
}

fn has_anchor(path: &Path, anchor: &str) -> io::Result<bool> {
    let text = fs::read_to_string(path)?;
    let mut seen = HashSet::new();
    for (_, line) in body(&text) {
        if line.contains(&format!("id=\"{anchor}\""))
            || line.contains(&format!("name=\"{anchor}\""))
        {
            return Ok(true);
        }
        let Some(title) = line
            .trim_start_matches('#')
            .strip_prefix(' ')
            .filter(|_| line.starts_with('#'))
        else {
            continue;
        };
        let mut title = title.to_owned();
        while let Some((before, link)) = title.split_once("](") {
            let Some((_, after)) = link.split_once(')') else {
                break;
            };
            title = format!("{before}]{after}");
        }
        let slug: String = title
            .trim()
            .to_lowercase()
            .replace(' ', "-")
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
            .collect();
        let mut id = slug.clone();
        let mut n = 0;
        while !seen.insert(id.clone()) {
            n += 1;
            id = format!("{slug}-{n}");
        }
        if anchor == id {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check(sync: bool) -> io::Result<()> {
    let mut errors = Vec::new();
    for (name, content) in [("AGENTS.md", AGENTS), ("README.md", README)] {
        let text = fs::read_to_string(name)?;
        let Some((before, rest)) = text.split_once(START) else {
            return Err(io::Error::other(format!("{name}: 시작 표식 없음")));
        };
        let Some((_, after)) = rest.split_once(END) else {
            return Err(io::Error::other(format!("{name}: 종료 표식 없음")));
        };
        let block = format!(
            "{START} — 동기화 명령은 mise run docs -- --sync . 이다. 이 구간은 직접 고치지 않는다. -->\n{content}\n{END}"
        );
        let new = format!("{before}{block}{after}");
        if new != text {
            if sync {
                fs::write(name, new)?;
            } else {
                errors.push(format!(
                    "{name}: 공통 구간 불일치 (mise run docs -- --sync .)"
                ));
            }
        }
    }
    if sync {
        return Ok(());
    }

    let index = fs::read_to_string("docs/README.md")?;
    let categories = [
        "architecture",
        "development",
        "features",
        "api",
        "decisions",
        "operations",
    ];
    for item in fs::read_dir("docs")? {
        let name = item?.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with('.') && name != "README.md" && !categories.contains(&name.as_ref()) {
            errors.push(format!("docs/{name}: 주제별 폴더로 이동해야 한다"));
        }
    }
    for category in categories {
        if !Path::new("docs").join(category).is_dir()
            || !body(&index)
                .flat_map(|(_, line)| targets(line))
                .any(|s| s.trim_start_matches("./").split('/').next() == Some(category))
        {
            errors.push(format!("docs/README.md: {category} 폴더 또는 링크 없음"));
        }
    }
    let topics = [
        ("docs/README.md", "문서 목차"),
        ("docs/features/requirements.md", "요구사항"),
        ("docs/architecture/overview.md", "기술 구조"),
        ("docs/development/verification.md", "검증 기준"),
        ("docs/development/documentation.md", "문서 작성과 관리"),
        ("docs/decisions/README.md", "설계 결정"),
    ];
    for (name, topic) in topics {
        if fs::read_to_string(name)?.lines().next() != Some(&format!("# {topic} — wirefish")) {
            errors.push(format!("{name}: 첫 제목 오류"));
        }
    }
    let mut files = Vec::new();
    let mut linked = HashSet::new();
    markdown(Path::new("."), &mut files)?;
    for file in &files {
        let name = file.display();
        let text = fs::read_to_string(file)?;
        let sections: Vec<_> = body(&text)
            .filter_map(|(_, s)| s.strip_prefix("## "))
            .collect();
        if file == Path::new("./AGENTS.md") {
            let required = [
                "프로젝트 범위",
                "작업별 참고 문서",
                "변경 규칙",
                "실행과 검증",
                "완료 기준",
            ];
            if sections
                .iter()
                .copied()
                .filter(|s| required.contains(s))
                .ne(required)
            {
                errors.push(format!("{name}: 필수 절 순서 오류"));
            }
        }
        if file == Path::new("./docs/architecture/overview.md")
            && (!sections.starts_with(&["아키텍처와 경계", "소스 구조"])
                || sections.last() != Some(&"남은 작업과 리스크"))
        {
            errors.push(format!("{name}: 기술 구조 절 순서 오류"));
        }
        if file.starts_with("./docs") {
            let stem = file.file_stem().unwrap().to_string_lossy();
            if stem != "README"
                && (!stem.starts_with(|c: char| c.is_ascii_lowercase())
                    || !stem.split('-').all(|s| {
                        !s.is_empty()
                            && s.bytes()
                                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                    }))
            {
                errors.push(format!("{name}: 문서 파일명 오류"));
            }
            if !text.lines().next().is_some_and(|t| {
                t.starts_with("# ")
                    && t.ends_with(" — wirefish")
                    && !t[2..].starts_with(|c: char| c.is_ascii_digit())
            }) {
                errors.push(format!("{name}: 문서 제목 오류"));
            }
        }
        let mut footer = false;
        let mut section = false;
        for (i, line) in body(&text) {
            section |= line.starts_with("## ");
            if file.starts_with("./docs")
                && section
                && line.starts_with('[')
                && line.contains(") · [")
                && line.ends_with(')')
            {
                footer = true;
            }
            if footer && line.starts_with('#') {
                errors.push(format!("{name}:{}: 하단 탐색 줄 뒤의 제목", i + 1));
            }
            for link in targets(line) {
                let (path, anchor) = link.split_once('#').unwrap_or((link, ""));
                let dest = if path.is_empty() {
                    file.clone()
                } else {
                    file.parent().unwrap().join(unquote(path)?)
                };
                if !dest.exists()
                    || (!anchor.is_empty()
                        && dest.extension().is_some_and(|ext| ext == "md")
                        && !has_anchor(&dest, &unquote(anchor)?.to_lowercase())?)
                {
                    errors.push(format!("{name}:{}: 없는 대상 {link}", i + 1));
                } else if !path.is_empty() {
                    linked.insert(dest.canonicalize()?);
                }
            }
        }
    }
    for file in files.iter().filter(|p| p.starts_with("./docs")) {
        if !linked.contains(&file.canonicalize()?) {
            errors.push(format!("{}: 등록되지 않은 문서", file.display()));
        }
    }
    for error in &errors {
        eprintln!("{error}");
    }
    if !errors.is_empty() {
        return Err(io::Error::other(format!("문서 오류 {}건", errors.len())));
    }
    println!("문서 검사 통과");
    Ok(())
}

fn main() -> io::Result<()> {
    let mut args = env::args().skip(1).peekable();
    let sync = args.next_if_eq("--sync").is_some();
    if let Some(root) = args.next() {
        env::set_current_dir(root)?;
    }
    if args.next().is_some() {
        return Err(io::Error::other(
            "사용법: check_docs [--sync] [저장소 경로]",
        ));
    }
    check(sync)
}

#[test]
fn local_links_outside_code_blocks() {
    assert_eq!(unquote("%ED%95%9C%20%EA%B8%80").unwrap(), "한 글");
    let text = "[a](a.md#제목) ![b](b.png) [c](https://example.com)\n```\n[x](bad)\n```\n<img src=\"c.png\">";
    assert_eq!(
        body(text).flat_map(|(_, s)| targets(s)).collect::<Vec<_>>(),
        ["a.md#제목", "b.png", "c.png"]
    );
}
