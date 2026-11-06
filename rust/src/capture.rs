#[cfg(any(target_os = "macos", test))]
mod bpf;
#[cfg(target_os = "macos")]
use bpf::{socket, receive};
mod output;
mod parse;
mod selfcheck;
mod tui;
use clap::Parser;
use output::Stats;
use std::{fs::File, io::{self, Write}, num::NonZeroUsize, path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Frame = (Duration, Vec<u8>);
static STOP: AtomicBool = AtomicBool::new(false);
#[derive(Parser)]
#[command(about = "wirefish 수신 전용 패킷 분석기")]
struct Opts {
    /// 3-패널 탐색기를 실행합니다
    #[arg(value_parser=["tui"])] mode: Option<String>,
    /// macOS · Linux 캡처 인터페이스
    #[arg(short='i', conflicts_with_all=["read","demo"])] iface: Option<String>,
    /// 필터를 통과한 패킷 수 제한
    #[arg(short = 'c')] count: Option<NonZeroUsize>,
    #[arg(short='p', value_parser=["tcp","udp","icmp","arp"])] proto: Option<String>,
    #[arg(long)] host: Option<String>,
    #[arg(long)] port: Option<u16>,
    #[arg(short = 'v')] verbose: bool,
    /// 통과한 프레임을 새 Ethernet pcap 파일에 저장합니다
    #[arg(short = 'w')] write: Option<PathBuf>,
    /// TUI에서 Ethernet pcap 파일을 엽니다
    #[arg(short = 'r', requires = "mode", conflicts_with = "demo")] read: Option<PathBuf>,
    #[arg(long, requires = "mode")] demo: bool,
    #[arg(long)] selfcheck: bool,
}
fn writer(o: &Opts) -> io::Result<Option<File>> {
    let Some(path) = &o.write else { return Ok(None) };
    let mut options = File::options();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.write(true).create_new(true).open(path)?;
    f.write_all(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0])?;
    #[cfg(unix)]
    if let (Some(uid), Some(gid)) = (sudo_id("SUDO_UID"), sudo_id("SUDO_GID"))
        && unsafe { libc::geteuid() } == 0
    {
        let _ = std::os::unix::fs::fchown(&f, Some(uid), Some(gid));
    }
    Ok(Some(f))
}
#[cfg(unix)]
fn sudo_id(var: &str) -> Option<u32> {
    std::env::var(var).ok()?.parse().ok()
}
fn save(file: &mut Option<File>, (ts, raw): &Frame) -> Result<()> {
    if let Some(f) = file {
        for n in [ts.as_secs().try_into()?, ts.subsec_micros(), raw.len().try_into()?, raw.len().try_into()?] {
            f.write_all(&n.to_le_bytes())?;
        }
        f.write_all(raw)?;
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn socket(iface: &str) -> Result<File> {
    use std::{ffi::CString, mem::{size_of_val, zeroed}, os::fd::FromRawFd};
    extern "C" fn stop(_: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }
    let iface = CString::new(iface)?;
    // The owned descriptor closes on every subsequent error path.
    unsafe {
        let index = libc::if_nametoindex(iface.as_ptr());
        if index == 0 { return Err(io::Error::last_os_error().into()); }
        let protocol = 3u16.to_be();
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol.into());
        if fd < 0 { return Err(io::Error::last_os_error().into()); }
        let file = File::from_raw_fd(fd);
        let mut addr: libc::sockaddr_ll = zeroed();
        addr.sll_family = libc::AF_PACKET as _;
        addr.sll_protocol = protocol;
        addr.sll_ifindex = index as _;
        if libc::bind(fd, (&addr as *const libc::sockaddr_ll).cast(), size_of_val(&addr) as _) < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let timeout = libc::timeval { tv_sec: 0, tv_usec: 100000 };
        if libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&timeout as *const libc::timeval).cast(), size_of_val(&timeout) as _)
            < 0
        {
            return Err(io::Error::last_os_error().into());
        }
        if libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t) == libc::SIG_ERR {
            return Err(io::Error::last_os_error().into());
        }
        Ok(file)
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn socket(_: &str) -> Result<File> {
    Err("실시간 캡처는 macOS와 Linux에서만 지원합니다".into())
}
#[cfg(not(target_os = "macos"))]
fn receive(mut sock: File, mut consume: impl FnMut(Frame) -> Result<bool>) -> Result<()> {
    use std::{io::Read, time::{SystemTime, UNIX_EPOCH}};
    let mut buf = vec![0; 65535];
    while !STOP.load(Ordering::Relaxed) {
        match sock.read(&mut buf) {
            Ok(n) => {
                if !consume((SystemTime::now().duration_since(UNIX_EPOCH)?, buf[..n].to_vec()))? { break; }
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
fn run(o: Opts) -> Result<()> {
    if o.selfcheck {
        selfcheck::run()?;
        if o.mode.is_some() {
            tui::selfcheck()?;
        }
        return Ok(());
    }
    if o.mode.is_some() { return tui::run(&o); }
    let Some(iface) = &o.iface else { return selfcheck::run() };
    let mut file = writer(&o)?;
    let sock = socket(iface)?;
    if o.port.is_none() {
        eprintln!("22번 포트(SSH)는 기본 제외됩니다. --port 로 지정하면 해제됩니다.");
    }
    let (mut stats, mut out) = (Stats::default(), io::stdout().lock());
    receive(sock, |frame| {
        let p = if o.verbose { parse::parse::<true>(&frame.1) } else { parse::parse::<false>(&frame.1) };
        if p.matches(&o) {
            writeln!(out, "{}", if o.verbose { p.layers.join("\n") } else { p.summary(frame.0) })?;
            p.report_error();
            save(&mut file, &frame)?;
            stats.add(&p);
        }
        Ok(o.count.is_none_or(|n| stats.total() < n.get()))
    })?;
    writeln!(out, "{}", stats.line())?;
    Ok(())
}
fn main() {
    let opts = Opts::try_parse().unwrap_or_else(|err| {
        if !err.use_stderr() { err.exit(); }
        eprintln!("{}", err.to_string().lines().next().unwrap_or("invalid arguments"));
        std::process::exit(1)
    });
    if let Err(e) = run(opts) {
        eprintln!("wirefish: {}", e.to_string().escape_debug());
        std::process::exit(1);
    }
}
