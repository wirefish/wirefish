use crate::{
    output::{hex, Packet, Stats},
    parse::parse,
    receive, save,
    selfcheck::frames,
    socket, writer, Frame, Opts, Result, STOP,
};
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyModifiers},
    execute, queue,
    style::{Attribute, Print, SetAttribute},
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use std::{
    cell::OnceCell,
    fs,
    io::{self, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

fn read_pcap(data: &[u8]) -> Result<Vec<Frame>> {
    let header = data.get(..24).ok_or("truncated pcap header")?;
    let (little, nano) = match &header[..4] {
        [212, 195, 178, 161] => (true, false),
        [161, 178, 195, 212] => (false, false),
        [77, 60, 178, 161] => (true, true),
        [161, 178, 60, 77] => (false, true),
        _ => return Err("unsupported pcap magic".into()),
    };
    let number = |s: &[u8]| {
        let bytes = s[..4].try_into().unwrap();
        if little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        }
    };
    if number(&header[20..]) != 1 {
        return Err("Ethernet pcap required".into());
    }
    let mut data = &data[24..];
    let mut records = Vec::new();
    while !data.is_empty() {
        let h = data.get(..16).ok_or("truncated pcap record")?;
        let n = number(&h[8..]) as usize;
        let raw = data[16..].get(..n).ok_or("truncated pcap payload")?;
        let sub = number(&h[4..]);
        let scale = if nano { 1 } else { 1000 };
        if sub >= 1_000_000_000 / scale {
            return Err("invalid pcap timestamp".into());
        }
        records.push((Duration::new(number(h).into(), sub * scale), raw.to_vec()));
        data = &data[16 + n..];
    }
    Ok(records)
}

struct Row {
    summary: String,
    details: OnceCell<Vec<String>>,
    raw: Vec<u8>,
}
impl Row {
    fn details(&self) -> &[String] {
        self.details.get_or_init(|| parse::<true>(&self.raw).layers)
    }
}
#[derive(Default)]
struct View {
    rows: Vec<Row>,
    visible: Vec<usize>,
    stats: Stats,
    focus: usize,
    at: [usize; 3],
    query: String,
    editing: Option<String>,
    follow: bool,
    help: bool,
    notice: String,
}
impl View {
    fn add(&mut self, p: Packet, frame: Frame) {
        self.stats.add(&p);
        let summary = p.summary(frame.0);
        if self.query.is_empty() || summary.to_ascii_lowercase().contains(&self.query) {
            self.visible.push(self.rows.len());
            if self.follow {
                self.at = [self.visible.len() - 1, 0, 0];
            }
        }
        if let Some((layer, reason)) = p.error {
            self.notice = format!("{layer}: {reason}");
        }
        self.rows.push(Row {
            summary,
            details: OnceCell::new(),
            raw: frame.1,
        });
    }
    fn filter(&mut self, text: String) {
        self.query = text.to_ascii_lowercase();
        self.visible = self
            .rows
            .iter()
            .enumerate()
            .filter_map(|(i, r)| {
                r.summary
                    .to_ascii_lowercase()
                    .contains(&self.query)
                    .then_some(i)
            })
            .collect();
        self.at = [0; 3];
    }
    fn selected(&self) -> Option<&Row> {
        self.visible.get(self.at[0]).map(|&i| &self.rows[i])
    }
    fn navigate(&mut self, delta: isize, edge: Option<bool>) {
        let n = match self.focus {
            0 => self.visible.len(),
            1 => self.selected().map_or(0, |r| r.details().len()),
            _ => self.selected().map_or(0, |r| r.raw.len().div_ceil(16)),
        }
        .saturating_sub(1);
        let pos = &mut self.at[self.focus];
        *pos = edge.map_or_else(
            || pos.saturating_add_signed(delta).min(n),
            |end| if end { n } else { 0 },
        );
        if self.focus == 0 {
            self.follow = false;
            self.at[1..].fill(0);
        }
    }
}
fn dump(raw: &[u8], i: usize) -> String {
    let ascii: String = raw
        .iter()
        .map(|&b| {
            if (32..127).contains(&b) {
                char::from(b)
            } else {
                '.'
            }
        })
        .collect();
    format!("{:04x}  {:47}  |{ascii}|", i * 16, hex(raw, " "))
}
struct Screen;
impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            SetAttribute(Attribute::Reset),
            cursor::Show,
            LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
}
fn render(v: &View, paused: bool) -> io::Result<[usize; 3]> {
    let (w, h) = terminal::size()?;
    let mut out = io::stdout().lock();
    queue!(out, cursor::MoveTo(0, 0), Clear(ClearType::All))?;
    let mut y = 0;
    let mut line = |s: &str, invert: bool| -> io::Result<()> {
        if y < h {
            queue!(
                out,
                cursor::MoveTo(0, y),
                SetAttribute(if invert {
                    Attribute::Reverse
                } else {
                    Attribute::Reset
                }),
                Print(
                    s.chars()
                        .take(w.saturating_sub(1) as usize)
                        .collect::<String>()
                ),
                SetAttribute(Attribute::Reset)
            )?;
            y += 1;
        }
        Ok(())
    };
    let space = usize::from(h.saturating_sub(5));
    let heights = [space / 2, space / 4, space - space / 2 - space / 4];
    line(
        &format!(
            "wirefish   {}   {}   {}   /{}   ? help",
            v.stats.line(),
            if paused { "PAUSED" } else { "" },
            if v.follow { "FOLLOW" } else { "" },
            v.query
        ),
        false,
    )?;
    for (panel, title) in ["Packets", "Layers", "Hex / ASCII"].iter().enumerate() {
        line(title, v.focus == panel)?;
        let start = if panel == 0 {
            v.at[0].saturating_sub(heights[0].saturating_sub(1))
        } else {
            v.at[panel]
        };
        for i in start..start + heights[panel] {
            let s = match panel {
                0 => v
                    .visible
                    .get(i)
                    .map(|&n| format!("{}  {}", n + 1, v.rows[n].summary)),
                1 => v.selected().and_then(|r| r.details().get(i)).cloned(),
                _ => v
                    .selected()
                    .and_then(|r| r.raw.chunks(16).nth(i))
                    .map(|b| dump(b, i)),
            };
            line(
                &s.unwrap_or_default(),
                panel == 0 && !v.visible.is_empty() && i == v.at[0],
            )?;
        }
    }
    if let Some(s) = &v.editing {
        line(&format!("/{s}"), true)?;
    } else if v.help {
        line("1/2/3 Tab: panel  j/k PgUp/PgDn g/G: scroll  /: search  Space: pause  f: follow  q: quit",true)?;
    } else {
        line(&v.notice, false)?;
    }
    out.flush()?;
    Ok(heights)
}
fn interact(
    v: &mut View,
    rx: &mpsc::Receiver<(Packet, Frame)>,
    pause: &AtomicBool,
    live: bool,
) -> Result<()> {
    terminal::enable_raw_mode()?;
    let _screen = Screen;
    execute!(io::stdout(), EnterAlternateScreen, cursor::Hide)?;
    loop {
        for (p, f) in rx.try_iter().take(256) {
            v.add(p, f);
        }
        if STOP.load(Ordering::Relaxed) {
            break;
        }
        let heights = render(v, pause.load(Ordering::Relaxed))?;
        if !event::poll(Duration::from_millis(80))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        use KeyCode::*;
        if key.code == Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            break;
        }
        if let Some(s) = &mut v.editing {
            match key.code {
                Enter => {
                    let query = v.editing.take().unwrap();
                    v.filter(query);
                }
                Esc => v.editing = None,
                Backspace => {
                    s.pop();
                }
                Char(c) if !c.is_control() => s.push(c),
                _ => {}
            }
            continue;
        }
        match key.code {
            Char('q') | Esc => break,
            Tab => v.focus = (v.focus + 1) % 3,
            Char(c @ '1'..='3') => v.focus = c as usize - '1' as usize,
            Up | Char('k') => v.navigate(-1, None),
            Down | Char('j') => v.navigate(1, None),
            PageUp => v.navigate(-(heights[v.focus] as isize), None),
            PageDown => v.navigate(heights[v.focus] as isize, None),
            Char('g') | Home => v.navigate(0, Some(false)),
            Char('G') | End => v.navigate(0, Some(true)),
            Char('/') => v.editing = Some(v.query.clone()),
            Char('?') => v.help = !v.help,
            Char(' ') if live => {
                pause.fetch_xor(true, Ordering::Relaxed);
            }
            Char('f') => v.follow = !v.follow,
            _ => {}
        }
    }
    Ok(())
}
pub fn run(o: &Opts) -> Result<()> {
    let records = if let Some(path) = &o.read {
        if let Some(out) = &o.write {
            #[cfg(unix)]
            if let Ok(dest) = out.metadata() {
                use std::os::unix::fs::MetadataExt;
                let src = path.metadata()?;
                if (dest.dev(), dest.ino()) == (src.dev(), src.ino()) {
                    return Err("입력과 출력 pcap은 다른 파일이어야 합니다".into());
                }
            }
        }
        read_pcap(&fs::read(path)?)?
    } else if o.iface.is_some() {
        Vec::new()
    } else {
        frames()
    };
    let mut file = writer(o)?;
    let sock = o.iface.as_deref().map(socket).transpose()?;
    let mut view = View {
        follow: sock.is_some(),
        ..View::default()
    };
    let (tx, rx) = mpsc::channel();
    let pause = AtomicBool::new(false);
    for frame in records {
        let p = parse::<false>(&frame.1);
        if p.matches(o) {
            p.report_error();
            save(&mut file, &frame)?;
            view.add(p, frame);
            if o.count.is_some_and(|n| view.stats.total() >= n.get()) {
                break;
            }
        }
    }
    std::thread::scope(|scope| -> Result<()> {
        let worker = sock.map(|sock| {
            scope.spawn(|| {
                let mut count = 0;
                let result = receive(sock, |frame| {
                    if !pause.load(Ordering::Relaxed) {
                        let p = parse::<false>(&frame.1);
                        if p.matches(o) {
                            save(&mut file, &frame)?;
                            p.report_error();
                            tx.send((p, frame))?;
                            count += 1;
                        }
                    }
                    Ok(o.count.is_none_or(|n| count < n.get()))
                });
                if result.is_err() {
                    STOP.store(true, Ordering::Relaxed);
                }
                result.map_err(|e| e.to_string())
            })
        });
        let ui = interact(&mut view, &rx, &pause, worker.is_some());
        STOP.store(true, Ordering::Relaxed);
        if let Some(handle) = worker {
            handle.join().map_err(|_| "capture thread failed")??;
        }
        for (p, f) in rx.try_iter() {
            view.add(p, f);
        }
        ui
    })?;
    println!("{}", view.stats.line());
    Ok(())
}
pub fn selfcheck() -> Result<()> {
    let mut v = View::default();
    for f in frames() {
        v.add(parse::<false>(&f.1), f);
    }
    v.filter("dns".into());
    if v.visible.len() != 2 || read_pcap(&[0; 24]).is_ok() {
        return Err("TUI 자체 점검 실패".into());
    }
    println!("TUI 자체 점검 통과");
    Ok(())
}

#[cfg(test)]
#[test]
fn classic_pcap_variants_and_record_bounds() {
    for little in [true, false] {
        for nano in [true, false] {
            let encode = |x: u32| {
                if little {
                    x.to_le_bytes()
                } else {
                    x.to_be_bytes()
                }
            };
            let magic = if nano { 0xa1b23c4d } else { 0xa1b2c3d4 };
            let mut bytes = encode(magic).to_vec();
            bytes.extend(if little { [2, 0, 4, 0] } else { [0, 2, 0, 4] });
            for n in [
                0,
                0,
                65535,
                1,
                5,
                if nano { 123_456_000 } else { 123_456 },
                3,
                3,
            ] {
                bytes.extend(encode(n));
            }
            bytes.extend([1, 2, 3]);
            assert_eq!(
                read_pcap(&bytes).unwrap(),
                [(Duration::new(5, 123_456_000), vec![1, 2, 3])]
            );
            for n in 0..bytes.len() {
                assert_eq!(read_pcap(&bytes[..n]).is_ok(), n == 24);
            }
        }
    }
}

#[test]
fn details_are_cached_only_for_opened_rows() {
    let mut view = View::default();
    for frame in frames() {
        view.add(parse::<false>(&frame.1), frame);
    }
    view.filter("DNS".into());
    assert!(view.rows.iter().all(|row| row.details.get().is_none()));
    let row = view.selected().unwrap();
    assert_eq!(row.details(), parse::<true>(&row.raw).layers);
    assert_eq!(
        view.rows
            .iter()
            .filter(|row| row.details.get().is_some())
            .count(),
        1
    );
}
