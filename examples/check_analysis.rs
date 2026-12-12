use std::{collections::HashSet, env, fs, io, net::Ipv4Addr, path::PathBuf, process::Command};

fn require(ok: bool, message: &str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(message.to_owned()))
    }
}

fn session_matches(sessions: &str, src: &str, dst: &str) -> bool {
    let matches =
        |addr: &str, endpoint: &str| addr == endpoint || addr == endpoint.replace(':', ".");
    sessions.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        fields.windows(3).any(|w| {
            matches(w[0], src)
                && matches(w[1], dst)
                && matches!(
                    w[2],
                    "ESTABLISHED"
                        | "TIME_WAIT"
                        | "CLOSE_WAIT"
                        | "FIN_WAIT1"
                        | "FIN_WAIT2"
                        | "LAST_ACK"
                        | "CLOSING"
                )
        })
    })
}

fn main() -> io::Result<()> {
    let dir = PathBuf::from(
        env::args_os()
            .nth(1)
            .ok_or_else(|| io::Error::other("분석 디렉터리 필요"))?,
    );
    let read = |name: &str| fs::read_to_string(dir.join(name));
    let dns = env::var("DNS_TARGET").unwrap_or_else(|_| "example.com".into());
    let trace = env::var("TRACE_TARGET").unwrap_or_else(|_| "8.8.8.8".into());
    let target: Ipv4Addr = trace
        .parse()
        .map_err(|_| io::Error::other("TRACE_TARGET은 IPv4 주소여야 합니다"))?;
    let probe_port = |port: &str| {
        port.parse::<u16>()
            .is_ok_and(|p| (33434..=33534).contains(&p))
    };
    for name in ["nslookup", "curl", "ping", "traceroute"] {
        require(
            read(&format!("{name}.exit"))?.trim() == "0",
            &format!("{name} failed"),
        )?;
    }
    let lookup = read("nslookup.txt")?;
    let sessions = read("netstat.txt")?;
    require(
        dir.join("http.stream.txt").is_file(),
        "HTTP stream export missing",
    )?;
    let (mut query, mut answer) = (false, false);
    let (mut syn, mut end, mut get, mut response, mut session) =
        (false, false, false, false, false);
    let (mut requests, mut replies) = (HashSet::new(), HashSet::new());
    let (mut probe, mut quoted) = (false, false);
    for name in ["dns", "http", "ping", "trace"] {
        let errors = read(&format!("{name}.capture.err"))?;
        require(
            !errors.lines().any(|l| l.starts_with("[ERROR]")),
            &format!("{name} capture error"),
        )?;
        let text = read(&format!("{name}.capture.txt"))?;
        for packet in text.split("[Ethernet]  ").skip(1) {
            let mut ip = None;
            let mut http = false;
            let mut icmp_error = false;
            for line in packet.lines().skip(1) {
                let fields: Vec<_> = line.split_whitespace().collect();
                match (name, fields.as_slice()) {
                    ("dns", ["[DNS]", _, flags, _, host, _, answers])
                        if *host == dns.trim_end_matches('.') =>
                    {
                        let flags = flags
                            .strip_prefix("flags=0x")
                            .and_then(|s| u16::from_str_radix(s, 16).ok())
                            .ok_or_else(|| io::Error::other("invalid DNS flags"))?;
                        if flags & 0x8000 == 0 {
                            query = true;
                        } else if let Some(list) =
                            answers.strip_prefix("answers=").filter(|s| *s != "-")
                        {
                            for address in list.split(',') {
                                require(
                                    lookup.split_whitespace().any(|s| s == address),
                                    "DNS answer mismatch",
                                )?;
                                answer = true;
                            }
                        }
                    }
                    (_, ["[IPv4]", src, "→", dst, ..]) => ip = Some((*src, *dst)),
                    ("http", ["[TCP]", src, "→", dst, _, flags, ..])
                        if *src == "80" || *dst == "80" =>
                    {
                        http = true;
                        for flag in flags.trim_start_matches("flags=").split(',') {
                            syn |= flag == "SYN";
                            end |= matches!(flag, "FIN" | "RST");
                        }
                        if let Some((a, b)) = ip
                            && *dst == "80"
                        {
                            session |= session_matches(
                                &sessions,
                                &format!("{a}:{src}"),
                                &format!("{b}:{dst}"),
                            );
                        }
                    }
                    ("http", ["[HTTP]", first, ..]) if http => {
                        get |= *first == "GET";
                        response |= first.starts_with("HTTP/");
                    }
                    ("ping", ["[ICMP]", kind, _, _, id, seq]) => {
                        let key = (id.to_string(), seq.to_string());
                        match *kind {
                            "type=8" => {
                                requests.insert(key);
                            }
                            "type=0" => {
                                replies.insert(key);
                            }
                            _ => {}
                        }
                    }
                    ("trace", ["[UDP]", _, "→", port, ..]) => {
                        probe |= ip.is_some_and(|(_, dst)| dst == trace) && probe_port(port);
                    }
                    ("trace", ["[ICMP]", "type=11" | "type=3", ..]) => icmp_error = true,
                    ("trace", ["[Quoted]", _, "→", dst, _, "proto=17", _, _, "→", port]) => {
                        quoted |= icmp_error && *dst == trace && probe_port(port);
                    }
                    _ => {}
                }
            }
        }
    }
    require(query && answer, "DNS query or response missing")?;
    require(syn && end && get && response, "incomplete HTTP session")?;
    require(session, "matching netstat session missing")?;
    require(
        !requests.is_disjoint(&replies),
        "matching ICMP Echo pair missing",
    )?;
    require(
        probe && quoted,
        "traceroute probe or ICMP quotation missing",
    )?;
    let filter = format!(
        "(icmp.type == 11 || icmp.type == 3) && ip.dst == {target} && udp.dstport >= 33434 && udp.dstport <= 33534"
    );
    let result = Command::new("tshark")
        .arg("-r")
        .arg(dir.join("trace.pcap"))
        .args(["-Y", &filter, "-T", "fields", "-e", "frame.number"])
        .output()?;
    require(
        result.status.success() && result.stdout.iter().any(u8::is_ascii_digit),
        "ICMP quotation missing (tshark)",
    )
}
