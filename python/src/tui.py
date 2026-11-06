#!/usr/bin/env python3
"""표준 라이브러리 curses 기반 wirefish 3-패널 TUI.

기존 CLI 4파일(capture/parse/output/selfcheck)의 파싱·필터·통계·pcap 저장을
그대로 재사용하며 실시간 캡처(-i), pcap 오프라인 분석(-r), 샘플 데모(--demo)를 제공한다.
"""
import curses, locale, os, queue, socket, struct, sys, threading, time, unicodedata
from contextlib import ExitStack, closing
from dataclasses import dataclass

import capture, output
from parse import esc, parse
from selfcheck import frames as demo_frames

PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
DETAIL_PREFIXES = (
    (("[Malformed]", "[ERROR]"), "err"),
    (("[HTTP]", "[DNS]", "[TLS]", "[Wire]"), "app"),
    (("[TCP]", "[UDP]", "[ICMP]", "[Quoted]"), "l4"),
    (("[Ethernet]", "[IPv4]", "[ARP]"), "l23"),
)
STYLES = {
    "TCP": ("cyan", 0), "HTTP": ("green", 0), "TLS": ("green", 0), "UDP": ("blue", 0),
    "DNS": ("blue", curses.A_BOLD), "ICMP": ("magenta", 0), "ARP": ("yellow", 0),
    "ERR": ("red", curses.A_BOLD), "meta": ("yellow", curses.A_BOLD), "l23": ("cyan", 0),
    "l4": ("magenta", 0), "app": ("green", curses.A_BOLD), "err": ("red", curses.A_BOLD),
    "muted": ("", curses.A_DIM),
}
HELP_LINES = (
    " wirefish TUI 단축키 ",
    "",
    "  ↑ / ↓, j / k       활성 패널 한 줄 이동",
    "  PgUp / PgDn        활성 패널 한 페이지 이동",
    "  g / G, Home / End  맨 위 / 맨 아래로 이동",
    "  Tab / Shift-Tab    패널 포커스 순환 (목록 → 상세 → Hex)",
    "  1 / 2 / 3          패널 직접 선택",
    "  /                  목록 검색·필터 입력 (빈 입력 시 해제)",
    "  Space              실시간 캡처 일시정지 / 재개",
    "  f                  최신 패킷 자동 추적(Follow) 토글",
    "  ? / Esc            이 도움말 닫기",
    "  q / Ctrl-C         종료 및 최종 통계 출력",
)

def _char_width(ch):
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1

def _disp_width(text):
    return sum(_char_width(ch) for ch in text)

def _clip_cols(text, max_cols):
    if max_cols <= 0:
        return ""
    out, cols = [], 0
    for ch in text:
        w = _char_width(ch)
        if cols + w > max_cols:
            break
        out.append(ch)
        cols += w
    return "".join(out)

def _pad_cols(text, cols):
    clipped = _clip_cols(text, cols)
    return clipped + " " * max(0, cols - _disp_width(clipped))

@dataclass(slots=True)
class PacketRecord:
    no: int
    ts: float
    raw: bytes
    proto: str
    summary: str
    details: list[tuple[str, str]] | None = None

def detail_lines(rec):
    """계층별 상세 패널용 (스타일 키, 텍스트) 줄 목록을 만든다."""
    if rec.details is not None:
        return rec.details
    pkt = parse(rec.raw, detail=True)
    ts_str = f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(rec.ts))}.{int(rec.ts % 1 * 1000):03d}"
    lines = [("meta", f"Frame #{rec.no}: {len(rec.raw)} bytes on wire, captured {ts_str}")]
    for line in pkt.layers:
        s = line.lstrip()
        style = next((st for prefixes, st in DETAIL_PREFIXES if s.startswith(prefixes)), "muted")
        lines.append((style, line))
    if pkt.error:
        lines.append(("err", "[ERROR] " + ": ".join(pkt.error)))
    rec.details = lines
    return lines

def hexdump_lines(raw, per_line=16):
    """Wireshark 스타일 오프셋 + Hex + ASCII 덤프 줄 목록을 만든다."""
    if not raw:
        return ["(empty frame)"]
    half, half_w = per_line // 2, per_line // 2 * 3 - 1
    out = []
    for off in range(0, len(raw), per_line):
        chunk = raw[off:off + per_line]
        hx = [f"{b:02x}" for b in chunk]
        hex_part = (
            f"{' '.join(hx[:half]):<{half_w}}  {' '.join(hx[half:]):<{half_w}}"
            if per_line >= 16 else " ".join(hx).ljust(per_line * 3 - 1)
        )
        ascii_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        out.append(f"{off:04x}  {hex_part}  |{ascii_part:<{per_line}}|")
    return out

def parse_pcap(data):
    """Parse Ethernet pcap bytes, checking each record before copying its frame."""
    if len(data) < 24:
        raise ValueError("pcap 글로벌 헤더가 잘렸습니다")
    if data[:4] not in PCAP_MAGIC:
        raise ValueError("지원하지 않는 pcap 형식입니다")
    endian, units = PCAP_MAGIC[data[:4]]
    network, = struct.unpack_from(endian + "I", data, 20)
    if network != 1:
        raise ValueError(f"Ethernet(1) 링크타입만 지원합니다(현재 {network})")
    frames, offset = [], 24
    header = struct.Struct(endian + "IIII")
    while offset < len(data):
        if len(data) - offset < header.size:
            raise ValueError("pcap 패킷 헤더가 잘렸습니다")
        sec, sub, size, _ = header.unpack_from(data, offset)
        offset += header.size
        if size > len(data) - offset:
            raise ValueError("pcap 패킷 데이터가 잘렸습니다")
        if sub >= units:
            raise ValueError("pcap 타임스탬프 범위 오류")
        frames.append((sec + sub / units, data[offset:offset + size]))
        offset += size
    return frames

def read_pcap(path):
    with open(path, "rb") as fh:
        return parse_pcap(fh.read())

class TuiState:
    """curses와 분리된 3-패널 TUI 상태 모델."""

    def __init__(self, mode, source_label, opts, notice=""):
        self.mode, self.source_label, self.opts, self.notice = mode, source_label, opts, notice
        self.records, self.filtered, self.stats = [], [], output.Stats()
        self.focus = self.list_scroll = 0
        self.at = [0, 0, 0]
        self.follow, self.paused, self.done = mode == "LIVE", False, mode != "LIVE"
        self.search_query = self.search_buf = ""
        self.search_mode = self.show_help = False

    def _matches_search(self, rec):
        return not self.search_query or self.search_query.lower() in rec.summary.lower()

    def add_packet(self, ts, raw, pkt=None):
        if pkt is None:
            pkt = parse(raw)
        proto = "ERR" if pkt.error else pkt.application.partition(" ")[0] or pkt.protocol or pkt.network
        rec = PacketRecord(len(self.records) + 1, ts, raw, proto, pkt.summary(ts))
        self.stats.add(pkt)
        self.records.append(rec)
        if self._matches_search(rec):
            self.filtered.append(rec)
            if self.follow:
                self.at = [len(self.filtered) - 1, 0, 0]
        return rec

    def current(self):
        sel = self.at[0]
        return self.filtered[sel] if 0 <= sel < len(self.filtered) else None

    def set_search(self, query):
        prev_no = cur.no if (cur := self.current()) else None
        self.search_query = query.strip()
        self.filtered = [r for r in self.records if self._matches_search(r)]
        if not self.filtered:
            self.at, self.list_scroll = [0, 0, 0], 0
        else:
            sel = next((i for i, r in enumerate(self.filtered) if r.no == prev_no), 0)
            self.at = [sel, 0, 0]

    def ensure_list_visible(self, visible_rows):
        rows = max(1, visible_rows)
        sel = self.at[0]
        if sel < self.list_scroll:
            self.list_scroll = sel
        elif sel >= self.list_scroll + rows:
            self.list_scroll = sel - rows + 1
        self.list_scroll = max(0, min(max(0, len(self.filtered) - rows), self.list_scroll))

    def navigate(self, delta, limits, list_rows, edge=None):
        hi = max(0, limits[self.focus])
        cur = self.at[self.focus]
        new = (hi if edge else 0) if edge is not None else max(0, min(hi, cur + delta))
        if self.focus == 0:
            if not self.filtered:
                self.at[0] = 0
                return
            if new != cur:
                self.at = [new, 0, 0]
            if new < len(self.filtered) - 1:
                self.follow = False
            self.ensure_list_visible(list_rows)
        else:
            self.at[self.focus] = new

class LiveCapture:
    """백그라운드 스레드에서 Ethernet 프레임을 수신해 큐로 전달한다."""

    def __init__(self, sock, opts, writer=None):
        self.sock, self.opts, self.writer = sock, opts, writer
        self.queue = queue.Queue()
        self.stop_event, self.pause_event = threading.Event(), threading.Event()
        self.error, self.done = None, False
        self._thread = threading.Thread(target=self._run, name="wirefish-live", daemon=True)

    def start(self):
        self.sock.settimeout(0.2)
        self._thread.start()

    def stop(self):
        self.stop_event.set()
        if self._thread.is_alive():
            self._thread.join(timeout=1.0)

    def drain_to(self, state, limit=None):
        count = 0
        while limit is None or count < limit:
            try:
                state.add_packet(*self.queue.get_nowait())
                count += 1
            except queue.Empty:
                break

    def _run(self):
        captured = 0
        try:
            while not self.stop_event.is_set():
                try:
                    ts, raw = capture.read_frame(self.sock)
                except (TimeoutError, socket.timeout, InterruptedError):
                    continue
                if self.pause_event.is_set():
                    continue
                pkt = parse(raw)
                if not pkt.matches(self.opts):
                    continue
                if self.writer:
                    self.writer.write(ts, raw)
                pkt.report_error()
                captured += 1
                self.queue.put_nowait((ts, raw, pkt))
                if self.opts.count and captured >= self.opts.count:
                    break
        except OSError as exc:
            if not self.stop_event.is_set():
                self.error = esc(str(exc))
        finally:
            self.done = True

def _init_colors():
    colors = {}
    if not curses.has_colors():
        return colors
    curses.start_color()
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK
    bar = (curses.COLOR_BLACK, curses.COLOR_CYAN)
    if curses.COLORS >= 1 << 24 and curses.has_extended_color_support():
        bar = (curses.COLOR_WHITE, 0x1679A7)
    elif curses.COLORS >= 256:
        bar = (curses.COLOR_WHITE, 24)  # xterm #005f87
    pairs = {
        "cyan": (curses.COLOR_CYAN, bg), "green": (curses.COLOR_GREEN, bg),
        "blue": (curses.COLOR_BLUE, bg), "magenta": (curses.COLOR_MAGENTA, bg),
        "yellow": (curses.COLOR_YELLOW, bg), "red": (curses.COLOR_RED, bg),
        "bar": bar, "active_hdr": (curses.COLOR_BLACK, curses.COLOR_WHITE),
    }
    for idx, (name, pair) in enumerate(pairs.items(), 1):
        try:
            curses.init_pair(idx, *pair)
            colors[name] = curses.color_pair(idx)
        except curses.error:
            colors[name] = 0
    return colors

def _safe_addstr(win, y, x, text, attr=0):
    max_y, max_x = win.getmaxyx()
    if not (0 <= y < max_y and x < max_x):
        return
    clipped = _clip_cols(text, max_x - x - (y == max_y - 1))
    if clipped:
        try:
            win.addstr(y, x, clipped, attr)
        except curses.error:
            pass

def _fill_line(win, y, text, attr):
    max_y, max_x = win.getmaxyx()
    _safe_addstr(win, y, 0, _pad_cols(text, max_x - (y == max_y - 1)), attr)

def _panel_header(win, y, title, focused, colors):
    attr = (colors.get("active_hdr", 0) | curses.A_BOLD) if focused else (curses.A_REVERSE | curses.A_DIM)
    _fill_line(win, y, f" {'▶' if focused else ' '} {title}", attr)

def _draw_list_panel(win, state, y, h, w, colors):
    cnt = f"{len(state.filtered)}/{len(state.records)}" if state.search_query else f"{len(state.filtered)}"
    _panel_header(win, y, f"[1] Packet List ({cnt}){' [FOLLOW]' if state.follow else ''}", state.focus == 0, colors)
    if h <= 1:
        return 0
    _safe_addstr(win, y + 1, 0, "  No. Time          Network  Source → Destination   Summary"[:w],
                 curses.A_UNDERLINE | curses.A_BOLD)
    rows = max(0, h - 2)
    if not rows:
        return 0
    state.ensure_list_visible(rows)
    if not state.filtered:
        _safe_addstr(win, y + 2, 2, "필터에 일치하는 패킷이 없습니다." if state.records else "패킷을 기다리는 중...", curses.A_DIM)
        return rows
    for row_i, rec in enumerate(state.filtered[state.list_scroll:state.list_scroll + rows]):
        line = f"{rec.no:>5} {rec.summary}"
        name, extra = STYLES.get(rec.proto, ("", 0))
        attr = colors.get(name, 0) | extra
        if state.list_scroll + row_i == state.at[0]:
            _fill_line(win, y + 2 + row_i, line, attr | curses.A_REVERSE | curses.A_BOLD)
        else:
            _safe_addstr(win, y + 2 + row_i, 0, line, attr)
    return rows

def _draw_text_panel(win, state, panel, y, h, title, lines, empty_msg, colors):
    _panel_header(win, y, title, state.focus == panel, colors)
    rows = max(0, h - 1)
    if not rows:
        return 0
    if not lines:
        _safe_addstr(win, y + 1, 2, empty_msg, curses.A_DIM)
        return rows
    scroll = max(0, min(max(0, len(lines) - rows), state.at[panel]))
    state.at[panel] = scroll
    for row_i, item in enumerate(lines[scroll:scroll + rows]):
        if panel == 1:
            name, extra = STYLES.get(item[0], ("", 0))
            _safe_addstr(win, y + 1 + row_i, 1, item[1], colors.get(name, 0) | extra)
        else:
            _safe_addstr(win, y + 1 + row_i, 1, item, 0)
    return rows

def _draw_help_overlay(win, max_y, max_x, colors):
    box_w = max(4, min(max_x - 4, max(_disp_width(x) for x in HELP_LINES) + 4))
    box_h = max(3, min(max_y - 2, len(HELP_LINES) + 2))
    top, left = max(0, (max_y - box_h) // 2), max(0, (max_x - box_w) // 2)
    border = ("+" + "-" * (box_w - 2) + "+")[:box_w]
    bar = colors.get("bar", 0) | curses.A_BOLD
    for row in range(box_h):
        _safe_addstr(win, top + row, left, " " * box_w, curses.A_REVERSE)
    _safe_addstr(win, top, left, border, bar)
    _safe_addstr(win, top + box_h - 1, left, border, bar)
    for i, text in enumerate(HELP_LINES[:box_h - 2]):
        _safe_addstr(win, top + 1 + i, left + 1, _pad_cols(text, box_w - 2), curses.A_REVERSE)

def _filter_badge(state):
    o = state.opts
    parts = [x for x in (
        f"p={o.proto}" if o.proto else "",
        f"host={o.host}" if o.host else "",
        f"port={o.port}" if o.port is not None else ("port!=22" if state.mode == "LIVE" else ""),
        f"c={o.count}" if o.count else "",
        f"find='{state.search_query}'" if state.search_query else "",
    ) if x]
    return " ".join(parts) or "all"

def _handle_key(ch, state, live, limits, panel_rows):
    if ch in (-1, curses.KEY_RESIZE):
        return True
    if state.show_help:
        if ch in (ord("?"), 27, ord("q"), ord("Q"), ord(" "), 10, 13):
            state.show_help = False
        return True
    if state.search_mode:
        if ch == 27:
            state.search_mode = False
        elif ch in (10, 13, curses.KEY_ENTER):
            state.set_search(state.search_buf)
            state.search_mode = False
        elif ch in (curses.KEY_BACKSPACE, 127, 8):
            state.search_buf = state.search_buf[:-1]
        elif 32 <= ch <= 126:
            state.search_buf += chr(ch)
        return True
    if ch in (ord("q"), ord("Q")):
        return False
    if ch == ord("?"):
        state.show_help = True
    elif ch == ord("/"):
        state.search_mode, state.search_buf = True, state.search_query
    elif ch in (ord("\t"), curses.KEY_BTAB):
        state.focus = (state.focus + (1 if ch == ord("\t") else -1)) % 3
    elif ch in (ord("1"), ord("2"), ord("3")):
        state.focus = ch - ord("1")
    elif ch in (curses.KEY_DOWN, ord("j"), curses.KEY_UP, ord("k")):
        state.navigate(1 if ch in (curses.KEY_DOWN, ord("j")) else -1, limits, panel_rows[0])
    elif ch in (curses.KEY_NPAGE, curses.KEY_PPAGE):
        page = max(1, panel_rows[state.focus] - 1)
        state.navigate(page if ch == curses.KEY_NPAGE else -page, limits, panel_rows[0])
    elif ch in (curses.KEY_HOME, ord("g"), curses.KEY_END, ord("G")):
        state.navigate(0, limits, panel_rows[0], edge=ch in (curses.KEY_END, ord("G")))
    elif ch == ord(" ") and live:
        state.paused = not state.paused
        live.pause_event.set() if state.paused else live.pause_event.clear()
        state.notice = "캡처 일시정지됨" if state.paused else ""
    elif ch in (ord("f"), ord("F")):
        state.follow = not state.follow
        if state.follow and state.filtered:
            state.at = [len(state.filtered) - 1, 0, 0]
            state.ensure_list_visible(panel_rows[0])
    return True

def _ui_loop(stdscr, state, live=None):
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    stdscr.keypad(True)
    stdscr.timeout(100)
    colors = _init_colors()
    while True:
        if live:
            live.drain_to(state, limit=256)
            if live.error:
                state.notice = f"수신 오류: {live.error}"
            if live.done:
                state.done = True
        max_y, max_x = stdscr.getmaxyx()
        stdscr.erase()
        if max_y < 14 or max_x < 48:
            _safe_addstr(stdscr, 0, 0, "wirefish TUI: 터미널 크기를 48x14 이상으로 키워주세요.",
                         colors.get("yellow", 0) | curses.A_BOLD)
            _safe_addstr(stdscr, 1, 0, f"현재 크기: {max_x}x{max_y}  (q: 종료)")
            stdscr.refresh()
            if stdscr.getch() in (ord("q"), ord("Q")):
                break
            continue
        body_h = max_y - 3
        list_h = max(4, min(body_h - 8, int(body_h * 0.44)))
        detail_h = max(4, min(body_h - list_h - 4, int(body_h * 0.30)))
        hex_h = body_h - list_h - detail_h
        rec = state.current()
        dlines = detail_lines(rec) if rec else []
        per_line = 16 if max_x >= 76 else 8
        hlines = hexdump_lines(rec.raw, per_line) if rec else []

        status = "PAUSED" if state.paused else ("DONE" if state.done else "CAPTURING")
        top_l = f" wirefish TUI | {state.mode}: {state.source_label} | filter: {_filter_badge(state)}"
        top_r = f"[{status}] "
        top_l_fit = _clip_cols(top_l, max(0, max_x - _disp_width(top_r) - 1))
        gap = max(1, max_x - _disp_width(top_l_fit) - _disp_width(top_r))
        bar = colors.get("bar", 0)
        _fill_line(stdscr, 0, top_l_fit + " " * gap + top_r, bar | curses.A_BOLD)

        list_rows = _draw_list_panel(stdscr, state, 1, list_h, max_x, colors)
        detail_rows = _draw_text_panel(
            stdscr, state, 1, 1 + list_h, detail_h,
            f"[2] Packet Details — {f'Frame #{rec.no} ({rec.proto})' if rec else 'No packet selected'}",
            dlines, "패킷을 선택하면 계층별 상세 구조가 표시됩니다.", colors,
        )
        hex_rows = _draw_text_panel(
            stdscr, state, 2, 1 + list_h + detail_h, hex_h,
            f"[3] Packet Bytes (Hex + ASCII) — {f'{len(rec.raw)} bytes ({per_line}B/row)' if rec else '0 bytes'}",
            hlines, "원시 프레임 바이트가 여기에 표시됩니다.", colors,
        )
        pos = f"{state.at[0] + 1}/{len(state.filtered)}" if state.filtered else "0/0"
        notice = f" | {state.notice}" if state.notice else ""
        _fill_line(stdscr, max_y - 2,
                   f" {state.stats.line()} | sel {pos} | [{('List', 'Detail', 'Hex')[state.focus]}]{notice}", bar)
        if state.search_mode:
            _fill_line(stdscr, max_y - 1, f" /{state.search_buf}_  (Enter:적용  Esc:취소)", curses.A_BOLD)
        else:
            _safe_addstr(stdscr, max_y - 1, 0,
                         " ↑↓/jk:이동  Tab/1-3:패널  /:검색  Space:일시정지  f:자동추적  ?:도움말  q:종료", curses.A_DIM)
        if state.show_help:
            _draw_help_overlay(stdscr, max_y, max_x, colors)
        stdscr.refresh()
        limits = (len(state.filtered) - 1, len(dlines) - max(1, detail_rows), len(hlines) - max(1, hex_rows))
        if not _handle_key(stdscr.getch(), state, live, limits, (list_rows, detail_rows, hex_rows)):
            break

def run_selfcheck():
    """curses TTY 없이 TUI 상태·캐시·pcap 경계를 점검한다."""
    st = TuiState("DEMO", "sample frames", capture.options(["tui"]))
    for ts, raw in demo_frames():
        st.add_packet(ts, raw)
    st.set_search("dns")
    assert len(st.filtered) == 2 and all(r.details is None for r in st.records)
    cached = detail_lines(st.current())
    assert detail_lines(st.current()) is cached
    try:
        parse_pcap(bytes(24))
        raise AssertionError("expected ValueError for invalid pcap")
    except ValueError:
        pass
    print("tui selfcheck: all checks passed")

def main(argv=None):
    opts = capture.options(["tui", *(sys.argv[1:] if argv is None else argv)])
    return run_selfcheck() if opts.selfcheck else run(opts)

def run(opts):
    locale.setlocale(locale.LC_ALL, "")
    state = None
    try:
        with ExitStack() as stack:
            if opts.read_pcap:
                if opts.pcap and os.path.exists(opts.pcap) and os.path.samefile(opts.read_pcap, opts.pcap):
                    sys.exit("입력과 출력 pcap은 다른 파일이어야 합니다")
                mode, label, notice = "PCAP", os.path.basename(opts.read_pcap), ""
                frames = read_pcap(opts.read_pcap)
            elif not opts.iface:
                mode, label, notice = "DEMO", "sample frames", "샘플 데모 모드 (-i/-r 지정 가능)"
                frames = demo_frames()
            writer = stack.enter_context(closing(capture.PcapWriter(opts.pcap))) if opts.pcap else None
            live = None
            if opts.iface:
                sock = stack.enter_context(closing(capture.open_socket(opts.iface)))
                notice = "SSH(22) 기본 제외 (--port로 해제)" if opts.port is None else ""
                state = TuiState("LIVE", opts.iface, opts, notice=notice)
                live = LiveCapture(sock, opts, writer=writer)
                live.start()
                stack.callback(live.drain_to, state)
                stack.callback(live.stop)
            else:
                state = TuiState(mode, label, opts, notice=notice)
                for ts, raw in frames:
                    pkt = parse(raw)
                    if not pkt.matches(opts):
                        continue
                    pkt.report_error()
                    if writer:
                        writer.write(ts, raw)
                    state.add_packet(ts, raw, pkt)
                    if opts.count and state.stats.captured >= opts.count:
                        break
            try:
                curses.wrapper(_ui_loop, state, live)
            except KeyboardInterrupt:
                pass
    except (OSError, ValueError) as exc:
        sys.exit(f"TUI 실행 실패: {esc(str(exc))}")
    except curses.error as exc:
        sys.exit(f"터미널(TTY) 초기화 실패: {esc(str(exc))}")
    if state is not None:
        print(state.stats.line())

if __name__ == "__main__":
    main()
