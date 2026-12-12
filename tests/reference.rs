use crate::{parse::parse, selfcheck::frames};
#[test]
fn reference_outputs() {
    use crate::Opts;
    use clap::Parser;
    let reference = include_str!("../fixtures/reference-output.txt");
    let samples = frames();
    let rows: Vec<_> = reference
        .strip_suffix('\n')
        .unwrap()
        .split("\n\n")
        .collect();
    assert_eq!(rows.len(), samples.len());
    for ((ts, raw), row) in samples.iter().zip(rows) {
        let pkt = parse(raw, true);
        let summary = pkt.summary(*ts);
        let (expected, layers) = row.split_once('\n').unwrap();
        assert_eq!(summary.split_once("  ").unwrap().1, expected);
        assert_eq!(pkt.layers.join("\n"), layers);
    }
    let opts = Opts::parse_from(["wirefish", "--port", "33434", "--host", "8.8.8.8"]);
    assert!(parse(&samples[11].1, true).matches(&opts));
    assert!(!parse(&samples[12].1, true).matches(&opts));
}

fn set_udp_lengths(raw: &mut [u8]) {
    let ip_len = (raw.len() - 14) as u16;
    raw[16..18].copy_from_slice(&ip_len.to_be_bytes());
    raw[38..40].copy_from_slice(&(ip_len - 20).to_be_bytes());
}

#[test]
fn dns_response_bounds() {
    let frame = &frames()[2].1;
    const DNS_OFFSET: usize = 42;
    let question = &frame[DNS_OFFSET + 12..];
    let response = |questions: u16, question_bytes: &[u8], records: &[&[u8]]| {
        let mut raw = frame[..DNS_OFFSET + 12].to_vec();
        raw[DNS_OFFSET + 2..DNS_OFFSET + 4].copy_from_slice(&0x8180u16.to_be_bytes());
        raw[DNS_OFFSET + 4..DNS_OFFSET + 6].copy_from_slice(&questions.to_be_bytes());
        raw[DNS_OFFSET + 6..DNS_OFFSET + 8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        raw.extend_from_slice(question_bytes);
        for record in records {
            raw.extend_from_slice(record);
        }
        set_udp_lengths(&mut raw);
        parse(&raw, true)
    };

    let a = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4];
    let cname = [0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12];
    let mut other_class = a;
    other_class[5] = 3;
    for (records, expected) in [
        (&[&cname[..], &a[..]][..], "answers=1.2.3.4"),
        (&[&other_class[..]][..], "answers=-"),
        (&[][..], "answers=-"),
    ] {
        let packet = response(1, question, records);
        assert!(packet.error.is_none(), "{:?}", packet.error);
        assert!(
            packet.application.ends_with(expected),
            "{}",
            packet.application
        );
    }
    let two_questions = [question, question].concat();
    let packet = response(2, &two_questions, &[&a]);
    assert!(packet.application.ends_with("answers=1.2.3.4"));
    assert!(
        response(1, &question[..question.len() - 1], &[])
            .error
            .is_some()
    );

    let mut short_a = a;
    short_a[11] = 3;
    let mut looped_name = a;
    looped_name[1] = (12 + question.len()) as u8;
    for record in [&a[..5], &a[..a.len() - 1], &short_a[..], &looped_name[..]] {
        assert!(
            response(1, question, &[record]).error.is_some(),
            "{record:?}"
        );
    }
}

#[test]
#[ignore = "local release benchmark"]
fn packet_throughput() {
    use crate::Frame;
    use std::time::Duration;
    use std::{hint::black_box, time::Instant};

    fn cpu_time_ns() -> i64 {
        let mut ts = std::mem::MaybeUninit::uninit();
        // clock_gettime initializes ts on success.
        let ts = unsafe {
            assert_eq!(
                libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, ts.as_mut_ptr()),
                0
            );
            ts.assume_init()
        };
        ts.tv_sec as i64 * 1_000_000_000 + ts.tv_nsec as i64
    }
    fn max_rss() -> i64 {
        let mut data = std::mem::MaybeUninit::uninit();
        // getrusage initializes the structure on success.
        let r = unsafe {
            assert_eq!(libc::getrusage(libc::RUSAGE_SELF, data.as_mut_ptr()), 0);
            data.assume_init()
        };
        r.ru_maxrss as i64
    }
    fn percentile(sorted: &[u128], pct: usize) -> u128 {
        let n = sorted.len();
        let pos = (n - 1) * pct;
        let (lo, rem) = (pos / 100, pos % 100);
        if rem == 0 || lo + 1 >= n {
            sorted[lo]
        } else {
            let diff = sorted[lo + 1] - sorted[lo];
            sorted[lo] + (diff * rem as u128 + 50) / 100
        }
    }
    fn clock_overhead_ns() -> u128 {
        const CLOCK_SAMPLES: usize = 100_000;
        let mut sum: u128 = 0;
        for _ in 0..CLOCK_SAMPLES {
            let start = Instant::now();
            sum += black_box(start).elapsed().as_nanos();
        }
        sum / CLOCK_SAMPLES as u128
    }

    fn bench(label: &str, input: &[Frame], step: impl Fn(&Frame)) {
        let mut rates = Vec::new();
        let mut cpu = Vec::new();
        for run in 0..=5 {
            let mut count = 0usize;
            let before = cpu_time_ns();
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(150) {
                for frame in input {
                    step(black_box(frame));
                }
                count += input.len();
            }
            let elapsed = start.elapsed().as_secs_f64();
            let used = cpu_time_ns() - before;
            if run > 0 {
                rates.push((count as f64 / elapsed) as u64);
                cpu.push(used as usize / count);
            }
        }
        rates.sort_unstable();
        cpu.sort_unstable();
        let peak = max_rss() * if cfg!(target_os = "linux") { 1024 } else { 1 };
        let overhead = clock_overhead_ns();
        let mut lat = Vec::new();
        for frame in input.iter().cycle().take(20_000) {
            let start = Instant::now();
            step(black_box(frame));
            lat.push(start.elapsed().as_nanos());
        }
        lat.sort_unstable();
        let delays = [50, 95, 99].map(|p| percentile(&lat, p).saturating_sub(overhead));
        println!(
            "{label}: {} frames/s, CPU {} ns/frame, p50/p95/p99 {delays:?} ns, peak RSS {peak} bytes",
            rates[2], cpu[2]
        );
    }

    fn measure(name: &str, input: &[Frame]) {
        assert!(!input.is_empty(), "no frames");
        for (ts, raw) in input {
            let fast = parse(raw, false);
            let full = parse(raw, true);
            assert_eq!(fast.error, full.error);
            assert_eq!(fast.summary(*ts), full.summary(*ts));
        }
        println!("{name} ({} frames)", input.len());
        bench("parse", input, |(_, raw)| {
            drop(black_box(parse(raw, false)))
        });
        bench("summary", input, |(ts, raw)| {
            drop(black_box(parse(raw, false).summary(*ts)))
        });
        bench("verbose", input, |(_, raw)| {
            drop(black_box(parse(raw, true).layers.join("\n")))
        });
    }

    if let Some(path) = std::env::var_os("WIREFISH_PCAP") {
        let input = crate::tui::read_pcap(&std::fs::read(path).unwrap()).unwrap();
        measure("pcap", &input);
        return;
    }
    let samples = frames();
    measure("demo", &samples);
    for size in [64, 512, 1500] {
        let (ts, mut raw) = samples[2].clone();
        raw.resize(size, 0);
        raw[36..38].copy_from_slice(&8000u16.to_be_bytes());
        set_udp_lengths(&mut raw);
        measure(&format!("udp-{size}"), &[(ts, raw)]);
    }
    let (ts, response) = &samples[3];
    let mut dns = vec![samples[2].clone()];
    for count in 1..=4u16 {
        let mut raw = response[..response.len() - 32].to_vec();
        raw[48..50].copy_from_slice(&count.to_be_bytes());
        for _ in 0..count {
            raw.extend_from_slice(&response[response.len() - 16..]);
        }
        set_udp_lengths(&mut raw);
        assert_eq!(
            parse(&raw, false)
                .application
                .matches("93.184.216.35")
                .count(),
            count as usize
        );
        dns.push((*ts, raw));
    }
    measure("dns", &dns);
    let truncated: Vec<_> = samples
        .iter()
        .flat_map(|(ts, raw)| (0..raw.len()).map(move |end| (*ts, raw[..end].to_vec())))
        .collect();
    measure("truncated", &truncated);
}

#[test]
fn summary_matches_detail_for_every_prefix() {
    for (ts, raw) in frames() {
        let millis = format!(".{:03}  ", ts.subsec_millis());
        for end in 0..=raw.len() {
            let fast = parse(&raw[..end], false);
            let full = parse(&raw[..end], true);
            assert!(fast.layers.is_empty());
            let summary = fast.summary(ts);
            let b = summary.as_bytes();
            assert!(b.len() >= 14 && b[2] == b':' && b[5] == b':' && summary[8..14] == millis);
            assert_eq!(summary, full.summary(ts));
            assert_eq!(fast.error, full.error);
            assert_eq!(fast.protocol, full.protocol);
            assert_eq!(fast.hosts, full.hosts);
            assert_eq!(fast.ports, full.ports);
        }
    }
}

#[test]
fn byte_formatting() {
    use crate::output::hex;
    let bytes: Vec<u8> = (0..=255).collect();
    for sep in ["", ":", " "] {
        let expected = bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(sep);
        assert_eq!(hex(&bytes, sep), expected);
    }
    let mut raw = frames()[6].1.clone();
    raw[54..61].copy_from_slice(b"\\\t\r\0\xff!\n");
    assert!(
        parse(&raw, false)
            .application
            .ends_with(r"\\\t\r\x00\xff!")
    );
}

#[cfg(unix)]
#[test]
fn private_new_pcap_only() {
    use clap::Parser;
    use std::{
        fs,
        io::{self, ErrorKind},
        os::unix::fs::{PermissionsExt, symlink},
    };
    let dir = std::env::temp_dir().join(format!("wirefish-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("out.pcap");
    let link = dir.join("link.pcap");
    let mut opts = crate::Opts::parse_from(["wirefish"]);
    opts.write = Some(path.clone());
    let file = crate::writer(&opts).unwrap().unwrap();
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o077, 0);
    crate::save(&mut Some(file), &frames()[0]).unwrap();
    let before = fs::read(&path).unwrap();
    assert_eq!(crate::tui::read_pcap(&before).unwrap(), &frames()[..1]);
    let hard = dir.join("hard.pcap");
    fs::hard_link(&path, &hard).unwrap();
    symlink(&path, &link).unwrap();
    opts.read = Some(path.clone());
    for dest in [&path, &link, &hard] {
        opts.write = Some(dest.clone());
        assert_eq!(
            crate::writer(&opts).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
        assert_eq!(
            crate::tui::run(&opts)
                .unwrap_err()
                .downcast_ref::<io::Error>()
                .unwrap()
                .kind(),
            ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn malformed_headers_preserve_the_error_layer() {
    let samples = frames();
    for (index, offset, byte, layer) in [
        (0, 15, 6, "arp"),
        (0, 16, 0x86, "arp"),
        (4, 14, 0x44, "ipv4"),
        (4, 17, 8, "ipv4"),
        (4, 17, 99, "ipv4"),
        (4, 46, 0x40, "tcp"),
        (4, 46, 0x80, "tcp"),
        (2, 39, 4, "udp"),
        (2, 39, 99, "udp"),
        (9, 17, 22, "icmp"),
    ] {
        let mut raw = samples[index].1.clone();
        raw[offset] = byte;
        let packet = parse(&raw, true);
        assert_eq!(packet.error.unwrap().0, layer);
        assert_eq!(
            packet.layers.last().unwrap().trim(),
            format!("[Malformed]  {layer}")
        );
        assert_eq!(parse(&raw, false).error, packet.error);
    }
}

#[test]
fn fragments_padding_and_port_priority() {
    let samples = frames();
    for offset in [0x2000u16, 185] {
        let mut raw = samples[4].1.clone();
        raw[20..22].copy_from_slice(&offset.to_be_bytes());
        let p = parse(&raw, false);
        assert!(p.ports.is_empty() && p.tail.starts_with("frag "));
    }
    let mut raw = samples[11].1.clone();
    raw[49] = 10;
    let quoted = parse(&raw, false);
    assert_eq!(quoted.hosts.len(), 4);
    assert!(quoted.ports.is_empty());

    let mut raw = samples[9].1.clone();
    raw[17] = 26;
    assert!(parse(&raw, false).tail.ends_with("hex=0042"));
    let mut raw = samples[6].1.clone();
    raw[34..36].copy_from_slice(&443u16.to_be_bytes());
    assert!(parse(&raw, false).application.starts_with("HTTP GET"));
    raw[34..36].copy_from_slice(&80u16.to_be_bytes());
    raw[36..38].copy_from_slice(&443u16.to_be_bytes());
    assert_eq!(parse(&raw, false).application, "TLS encrypted");
    raw[34..38].copy_from_slice(&[0, 1, 0, 53]);
    let packet = parse(&raw, false);
    assert!(packet.application.is_empty());
    assert!(packet.tail.ends_with(&crate::output::hex(&raw[54..70], "")));
}

#[test]
fn dns_question_names() {
    let mut raw = frames()[2].1.clone();
    for label in [
        vec![0xc0, 12],
        vec![0xc0, 255],
        vec![7, b'a'],
        [63; 256].to_vec(),
    ] {
        raw.truncate(54);
        raw.extend(label);
        raw.extend([0, 0, 1, 0, 1]);
        set_udp_lengths(&mut raw);
        assert_eq!(
            parse(&raw, false).error,
            Some(("dns", "bad question name"))
        );
    }
    raw.truncate(54);
    raw.extend(b"\x03a\xffb\0\0\x01\0\x01");
    set_udp_lengths(&mut raw);
    assert!(parse(&raw, false).application.contains(r"a\xffb"));
    raw[46..48].fill(0);
    assert!(parse(&raw, false).application.contains("qtype=None"));
}

#[test]
fn live_ssh_filter_stats_and_millisecond_boundaries() {
    use clap::Parser;
    use std::time::Duration;
    let mut samples = frames();
    let mut stats = crate::output::Stats::default();
    for (_, raw) in &samples {
        stats.add(&parse(raw, false));
    }
    assert_eq!(
        stats.line(),
        "captured 14  |  TCP 5  UDP 2  ICMP 4  ARP 2  other 1"
    );
    samples[4].1[36..38].copy_from_slice(&22u16.to_be_bytes());
    let ssh = parse(&samples[4].1, false);
    let mut opts = crate::Opts::parse_from(["wirefish", "-i", "test0"]);
    assert!(!ssh.matches(&opts));
    opts.iface = None;
    assert!(ssh.matches(&opts));
    opts = crate::Opts::parse_from(["wirefish", "-i", "test0", "--port", "22"]);
    assert!(ssh.matches(&opts));
    for (us, ms) in [(324000, ".324"), (323999, ".323"), (999999, ".999")] {
        assert!(
            ssh.summary(Duration::from_micros(us))
                .split_once("  ")
                .unwrap()
                .0
                .ends_with(ms)
        );
    }
    let s0 = ssh.summary(Duration::from_secs(1_700_000_000));
    let s1 = ssh.summary(Duration::from_secs(1_700_000_001));
    assert_eq!(&s0[..6], &s1[..6]);
    assert_eq!(&s0[6..8], "20");
    assert_eq!(&s1[6..8], "21");
    assert!(ssh.summary(Duration::MAX).starts_with("00:00:00.999  "));
}
