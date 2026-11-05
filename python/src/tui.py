#!/usr/bin/env python3
"""표준 라이브러리 curses 기반 wirefish 3-패널 TUI.

기존 CLI 4파일(capture/parse/output/selfcheck)의 파싱·필터·통계·pcap 저장을
그대로 재사용하며 실시간 캡처(-i), pcap 오프라인 분석(-r), 샘플 데모(--demo)를 제공한다.
"""
import curses, locale, os, queue, socket, struct, sys, tempfile, threading, time, types, unicodedata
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
PROTO_STYLE = {
    "TCP": ("cyan", 0), "HTTP": ("green", 0), "TLS": ("green", 0), "UDP": ("blue", 0),
    "DNS": ("blue", curses.A_BOLD), "ICMP": ("magenta", 0), "ARP": ("yellow", 0), "ERR": ("red", curses.A_BOLD),
}
DETAIL_STYLE = {
    "meta": ("yellow", curses.A_BOLD), "l23": ("cyan", 0), "l4": ("magenta", 0),
    "app": ("green", curses.A_BOLD), "err": ("red", curses.A_BOLD), "muted": ("", curses.A_DIM),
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

def _clamp(val, hi):
    return max(0, min(hi, val))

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
        if per_line >= 16:
            hex_part = f"{' '.join(hx[:half]):<{half_w}}  {' '.join(hx[half:]):<{half_w}}"
        else:
            hex_part = " ".join(hx).ljust(per_line * 3 - 1)
        ascii_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        out.append(f"{off:04x}  {hex_part}  |{ascii_part:<{per_line}}|")
    return out

def read_pcap(path):
    """Read an Ethernet pcap, checking each record before copying its frame."""
    with open(path, "rb") as fh:
        data = fh.read()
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


class TuiState:
    """curses와 분리된 3-패널 TUI 상태 모델."""

    def __init__(self, mode, source_label, opts, notice=""):
        self.mode, self.source_label, self.opts, self.notice = mode, source_label, opts, notice
        self.records, self.filtered, self.stats = [], [], output.Stats()
        self.focus = self.selected = self.list_scroll = self.detail_scroll = self.hex_scroll = 0
        self.follow, self.paused, self.done = mode == "LIVE", False, mode != "LIVE"
        self.search_query = self.search_buf = ""
        self.search_mode = self.show_help = False

    def _reset_subscroll(self):
        self.detail_scroll = self.hex_scroll = 0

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
                self.selected = len(self.filtered) - 1
                self._reset_subscroll()
        return rec

    def current(self):
        return self.filtered[self.selected] if 0 <= self.selected < len(self.filtered) else None

    def set_search(self, query):
        prev_no = cur.no if (cur := self.current()) else None
        self.search_query = query.strip()
        self.filtered = [r for r in self.records if self._matches_search(r)]
        if not self.filtered:
            self.selected = self.list_scroll = 0
        else:
            self.selected = next((i for i, r in enumerate(self.filtered) if r.no == prev_no), 0)
        self._reset_subscroll()

    def set_focus(self, panel):
        self.focus = panel % 3

    def ensure_list_visible(self, visible_rows):
        rows = max(1, visible_rows)
        if self.selected < self.list_scroll:
            self.list_scroll = self.selected
        elif self.selected >= self.list_scroll + rows:
            self.list_scroll = self.selected - rows + 1
        self.list_scroll = _clamp(self.list_scroll, max(0, len(self.filtered) - rows))

    def move_selection(self, delta, visible_rows):
        if not self.filtered:
            self.selected = 0
            return
        new = _clamp(self.selected + delta, len(self.filtered) - 1)
        if new != self.selected:
            self.selected = new
            self._reset_subscroll()
        if self.selected < len(self.filtered) - 1:
            self.follow = False
        self.ensure_list_visible(visible_rows)

    def _scroll_sub(self, attr, total, rows, delta=None, to_end=False):
        max_off = max(0, total - max(1, rows))
        val = _clamp(getattr(self, attr) + delta, max_off) if delta is not None else (max_off if to_end else 0)
        setattr(self, attr, val)

    def scroll_active(self, delta, list_rows, detail_total, detail_rows, hex_total, hex_rows):
        if self.focus == 0:
            self.move_selection(delta, list_rows)
        elif self.focus == 1:
            self._scroll_sub("detail_scroll", detail_total, detail_rows, delta=delta)
        else:
            self._scroll_sub("hex_scroll", hex_total, hex_rows, delta=delta)

    def jump_edge(self, to_end, list_rows, detail_total, detail_rows, hex_total, hex_rows):
        if self.focus == 0:
            if not self.filtered:
                return
            self.selected = len(self.filtered) - 1 if to_end else 0
            self._reset_subscroll()
            if not to_end:
                self.follow = False
            self.ensure_list_visible(list_rows)
        elif self.focus == 1:
            self._scroll_sub("detail_scroll", detail_total, detail_rows, to_end=to_end)
        else:
            self._scroll_sub("hex_scroll", hex_total, hex_rows, to_end=to_end)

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

    def set_paused(self, paused):
        (self.pause_event.set if paused else self.pause_event.clear)()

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

def _safe_addstr(win, y, x, text, attr=0):
    max_y, max_x = win.getmaxyx()
    if not (0 <= y < max_y and x < max_x):
        return
    if x < 0:
        skip, idx = -x, 0
        while idx < len(text) and skip > 0:
            skip -= _char_width(text[idx])
            idx += 1
        text, x = text[idx:], max(0, -skip)
    limit = max_x - x - (y == max_y - 1)
    clipped = _clip_cols(text, limit)
    if clipped:
        try:
            win.addstr(y, x, clipped, attr)
        except curses.error:
            pass

def _fill_line(win, y, text, attr):
    max_y, max_x = win.getmaxyx()
    limit = max_x - (y == max_y - 1)
    _safe_addstr(win, y, 0, _pad_cols(text, limit), attr)

class CursesApp:
    """Wireshark 스타일 3-패널 curses UI."""

    def __init__(self, state, live=None):
        self.state, self.live, self.colors = state, live, {}

    def _init_colors(self):
        if not curses.has_colors():
            return
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            bg = curses.COLOR_BLACK
        pairs = {
            "cyan": (curses.COLOR_CYAN, bg), "green": (curses.COLOR_GREEN, bg),
            "blue": (curses.COLOR_BLUE, bg), "magenta": (curses.COLOR_MAGENTA, bg),
            "yellow": (curses.COLOR_YELLOW, bg), "red": (curses.COLOR_RED, bg),
            "bar": (curses.COLOR_BLACK, curses.COLOR_CYAN), "active_hdr": (curses.COLOR_BLACK, curses.COLOR_WHITE),
        }
        for idx, (name, (fg, pbg)) in enumerate(pairs.items(), 1):
            try:
                curses.init_pair(idx, fg, pbg)
                self.colors[name] = curses.color_pair(idx)
            except curses.error:
                self.colors[name] = 0

    def _c(self, name, extra=0):
        return self.colors.get(name, 0) | extra

    def _style(self, table, key):
        name, extra = table.get(key, ("", 0))
        return self._c(name, extra)

    def _layout(self, max_y):
        body_h = max_y - 3
        list_h = max(4, min(body_h - 8, int(body_h * 0.44)))
        detail_h = max(4, min(body_h - list_h - 4, int(body_h * 0.30)))
        return (1, list_h), (1 + list_h, detail_h), (1 + list_h + detail_h, body_h - list_h - detail_h)

    def _filter_badge(self):
        o = self.state.opts
        parts = [x for x in (
            f"p={o.proto}" if o.proto else "",
            f"host={o.host}" if o.host else "",
            f"port={o.port}" if o.port is not None else ("port!=22" if self.state.mode == "LIVE" else ""),
            f"c={o.count}" if o.count else "",
            f"find='{self.state.search_query}'" if self.state.search_query else "",
        ) if x]
        return " ".join(parts) or "all"

    def _draw_panel_header(self, win, y, title, focused):
        attr = self._c("active_hdr", curses.A_BOLD) if focused else (curses.A_REVERSE | curses.A_DIM)
        _fill_line(win, y, f" {'▶' if focused else ' '} {title}", attr)

    def _draw_list_panel(self, win, y, h, w):
        st = self.state
        cnt = f"{len(st.filtered)}/{len(st.records)}" if st.search_query else f"{len(st.filtered)}"
        self._draw_panel_header(win, y, f"[1] Packet List ({cnt}){' [FOLLOW]' if st.follow else ''}", st.focus == 0)
        if h <= 1:
            return 0
        hdr = "  No. Time          Network  Source → Destination   Summary"
        _safe_addstr(win, y + 1, 0, hdr[:w], curses.A_UNDERLINE | curses.A_BOLD)
        rows = max(0, h - 2)
        if not rows:
            return 0
        st.ensure_list_visible(rows)
        if not st.filtered:
            _safe_addstr(win, y + 2, 2, "필터에 일치하는 패킷이 없습니다." if st.records else "패킷을 기다리는 중...", curses.A_DIM)
            return rows
        for row_i, rec in enumerate(st.filtered[st.list_scroll:st.list_scroll + rows]):
            line = f"{rec.no:>5} {rec.summary}"
            attr = self._style(PROTO_STYLE, rec.proto)
            if st.list_scroll + row_i == st.selected:
                _fill_line(win, y + 2 + row_i, line, attr | curses.A_REVERSE | curses.A_BOLD)
            else:
                _safe_addstr(win, y + 2 + row_i, 0, line, attr)
        return rows

    def _draw_text_panel(self, win, y, h, title, focused, lines, scroll_attr, empty_msg, fmt):
        self._draw_panel_header(win, y, title, focused)
        rows = max(0, h - 1)
        if not rows:
            return 0
        if not lines:
            _safe_addstr(win, y + 1, 2, empty_msg, curses.A_DIM)
            return rows
        scroll = _clamp(getattr(self.state, scroll_attr), max(0, len(lines) - rows))
        setattr(self.state, scroll_attr, scroll)
        for row_i, item in enumerate(lines[scroll:scroll + rows]):
            text, attr = fmt(item)
            _safe_addstr(win, y + 1 + row_i, 1, text, attr)
        return rows

    def _draw_help_overlay(self, win, max_y, max_x):
        box_w = max(4, min(max_x - 4, max(_disp_width(x) for x in HELP_LINES) + 4))
        box_h = max(3, min(max_y - 2, len(HELP_LINES) + 2))
        top, left = max(0, (max_y - box_h) // 2), max(0, (max_x - box_w) // 2)
        border = ("+" + "-" * (box_w - 2) + "+")[:box_w]
        for row in range(box_h):
            _safe_addstr(win, top + row, left, " " * box_w, curses.A_REVERSE)
        _safe_addstr(win, top, left, border, self._c("bar", curses.A_BOLD))
        _safe_addstr(win, top + box_h - 1, left, border, self._c("bar", curses.A_BOLD))
        for i, text in enumerate(HELP_LINES[:box_h - 2]):
            _safe_addstr(win, top + 1 + i, left + 1, _pad_cols(text, box_w - 2), curses.A_REVERSE)

    def _drain_live(self):
        if not self.live:
            return
        self.live.drain_to(self.state, limit=256)
        if self.live.error:
            self.state.notice = f"수신 오류: {self.live.error}"
        if self.live.done:
            self.state.done = True

    def _handle_key(self, ch, bounds, panel_rows):
        st = self.state
        if ch in (-1, curses.KEY_RESIZE):
            return True
        if st.show_help:
            if ch in (ord("?"), 27, ord("q"), ord("Q"), ord(" "), 10, 13):
                st.show_help = False
            return True
        if st.search_mode:
            if ch == 27:
                st.search_mode = False
            elif ch in (10, 13, curses.KEY_ENTER):
                st.set_search(st.search_buf)
                st.search_mode = False
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                st.search_buf = st.search_buf[:-1]
            elif 32 <= ch <= 126:
                st.search_buf += chr(ch)
            return True
        if ch in (ord("q"), ord("Q")):
            return False
        if ch == ord("?"):
            st.show_help = True
        elif ch == ord("/"):
            st.search_mode, st.search_buf = True, st.search_query
        elif ch in (ord("\t"), curses.KEY_BTAB):
            st.set_focus(st.focus + (1 if ch == ord("\t") else -1))
        elif ch in (ord("1"), ord("2"), ord("3")):
            st.set_focus(ch - ord("1"))
        elif ch in (curses.KEY_DOWN, ord("j"), curses.KEY_UP, ord("k")):
            st.scroll_active(1 if ch in (curses.KEY_DOWN, ord("j")) else -1, *bounds)
        elif ch in (curses.KEY_NPAGE, curses.KEY_PPAGE):
            page = max(1, panel_rows[st.focus] - 1)
            st.scroll_active(page if ch == curses.KEY_NPAGE else -page, *bounds)
        elif ch in (curses.KEY_HOME, ord("g"), curses.KEY_END, ord("G")):
            st.jump_edge(ch in (curses.KEY_END, ord("G")), *bounds)
        elif ch == ord(" ") and self.live:
            st.paused = not st.paused
            self.live.set_paused(st.paused)
            st.notice = "캡처 일시정지됨" if st.paused else ""
        elif ch in (ord("f"), ord("F")):
            st.follow = not st.follow
            if st.follow and st.filtered:
                st.selected = len(st.filtered) - 1
                st._reset_subscroll()
                st.ensure_list_visible(bounds[0])
        return True

    def run(self, stdscr):
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        stdscr.keypad(True)
        stdscr.timeout(100)
        self._init_colors()
        st = self.state
        while True:
            self._drain_live()
            max_y, max_x = stdscr.getmaxyx()
            stdscr.erase()
            if max_y < 14 or max_x < 48:
                _safe_addstr(stdscr, 0, 0, "wirefish TUI: 터미널 크기를 48x14 이상으로 키워주세요.", self._c("yellow", curses.A_BOLD))
                _safe_addstr(stdscr, 1, 0, f"현재 크기: {max_x}x{max_y}  (q: 종료)")
                stdscr.refresh()
                if stdscr.getch() in (ord("q"), ord("Q")):
                    break
                continue
            (ly, lh), (dy, dh), (hy, hh) = self._layout(max_y)
            rec = st.current()
            dlines = detail_lines(rec) if rec else []
            per_line = 16 if max_x >= 76 else 8
            hlines = hexdump_lines(rec.raw, per_line) if rec else []

            status = "PAUSED" if st.paused else ("DONE" if st.done else "CAPTURING")
            top_l = f" wirefish TUI | {st.mode}: {st.source_label} | filter: {self._filter_badge()}"
            top_r = f"[{status}] "
            top_l_fit = _clip_cols(top_l, max(0, max_x - _disp_width(top_r) - 1))
            gap = max(1, max_x - _disp_width(top_l_fit) - _disp_width(top_r))
            _fill_line(stdscr, 0, top_l_fit + " " * gap + top_r, self._c("bar", curses.A_BOLD))

            list_rows = self._draw_list_panel(stdscr, ly, lh, max_x)
            detail_rows = self._draw_text_panel(
                stdscr, dy, dh, f"[2] Packet Details — {f'Frame #{rec.no} ({rec.proto})' if rec else 'No packet selected'}",
                st.focus == 1, dlines, "detail_scroll", "패킷을 선택하면 계층별 상세 구조가 표시됩니다.",
                lambda item: (item[1], self._style(DETAIL_STYLE, item[0])),
            )
            hex_rows = self._draw_text_panel(
                stdscr, hy, hh, f"[3] Packet Bytes (Hex + ASCII) — {f'{len(rec.raw)} bytes ({per_line}B/row)' if rec else '0 bytes'}",
                st.focus == 2, hlines, "hex_scroll", "원시 프레임 바이트가 여기에 표시됩니다.", lambda item: (item, 0),
            )
            pos = f"{st.selected + 1}/{len(st.filtered)}" if st.filtered else "0/0"
            notice = f" | {st.notice}" if st.notice else ""
            _fill_line(stdscr, max_y - 2, f" {st.stats.line()} | sel {pos} | [{('List', 'Detail', 'Hex')[st.focus]}]{notice}", self._c("bar"))
            if st.search_mode:
                _fill_line(stdscr, max_y - 1, f" /{st.search_buf}_  (Enter:적용  Esc:취소)", curses.A_BOLD)
            else:
                _safe_addstr(stdscr, max_y - 1, 0, " ↑↓/jk:이동  Tab/1-3:패널  /:검색  Space:일시정지  f:자동추적  ?:도움말  q:종료", curses.A_DIM)
            if st.show_help:
                self._draw_help_overlay(stdscr, max_y, max_x)
            stdscr.refresh()
            if not self._handle_key(stdscr.getch(), (list_rows, len(dlines), detail_rows, len(hlines), hex_rows), (list_rows, detail_rows, hex_rows)):
                break

def run_selfcheck():
    """curses TTY 없이 pcap 리더·데모·3-패널 모델·필터·스크롤을 자체 점검한다."""
    opts = types.SimpleNamespace(iface="test0", proto=None, host=None, port=None, count=None)
    samples = demo_frames()
    assert len(samples) >= 12
    with tempfile.TemporaryDirectory() as td:
        pcap_path = os.path.join(td, "demo.pcap")
        with closing(capture.PcapWriter(pcap_path)) as writer:
            for ts, raw in samples:
                writer.write(ts, raw)
        loaded = read_pcap(pcap_path)
        assert [r for _, r in loaded] == [r for _, r in samples]
        be_path, raw0 = os.path.join(td, "be_ns.pcap"), samples[0][1]
        with open(be_path, "wb") as fh:
            fh.write(b"\xa1\xb2\x3c\x4d" + struct.pack(">HHiIII", 2, 4, 0, 0, 65535, 1))
            fh.write(struct.pack(">IIII", 100, 500_000_000, len(raw0), len(raw0)) + raw0)
        be_loaded = read_pcap(be_path)
        assert len(be_loaded) == 1 and abs(be_loaded[0][0] - 100.5) < 1e-6 and be_loaded[0][1] == raw0
        for name, data in (
            ("bad_time.pcap", struct.pack("<IHHiIII4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1, 0, 1_000_000, 0, 0)),
            ("bad_magic.pcap", b"\x0a\x0d\x0d\x0a" + b"\x00" * 20),
            ("bad_link.pcap", struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 113)),
            ("trunc_rec.pcap", struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1, 0, 20, 20) + b"\x00" * 5),
        ):
            bad_p = os.path.join(td, name)
            with open(bad_p, "wb") as fh:
                fh.write(data)
            try:
                read_pcap(bad_p)
                raise AssertionError(f"expected ValueError for {name}")
            except ValueError:
                pass
    st = TuiState("DEMO", "sample frames", opts)
    for ts, raw in samples:
        pkt = parse(raw)
        if pkt.matches(opts):
            st.add_packet(ts, raw, pkt)
    assert st.stats.captured == len(samples) and {"ARP", "DNS", "TCP", "HTTP", "TLS", "ICMP", "ERR"} <= {r.proto for r in st.records}
    dns_rec = next(r for r in st.records if r.proto == "DNS" and "93.184.216.34" in r.summary)
    st.set_search("[Wire]")
    assert not st.filtered and all(r.details is None for r in st.records)
    st.set_search("")
    d_lines = detail_lines(dns_rec)
    assert detail_lines(dns_rec) is d_lines and sum(r.details is not None for r in st.records) == 1
    assert any("[DNS]" in t for _, t in d_lines) and any("[Wire]" in t for _, t in d_lines)
    h16, h8 = hexdump_lines(dns_rec.raw, 16), hexdump_lines(dns_rec.raw, 8)
    assert h16[0].startswith("0000  ") and "|" in h16[0] and len(h8) >= len(h16)
    err_rec = next(r for r in st.records if r.proto == "ERR")
    assert any(s == "err" and "[ERROR]" in t for s, t in detail_lines(err_rec))
    st.set_search("33434")
    assert len(st.filtered) == 1 and st.filtered[0].proto == "ICMP"
    matched_no = st.filtered[0].no
    st.set_search("")
    assert len(st.filtered) == len(samples) and st.current().no == matched_no
    st.jump_edge(False, 5, 10, 4, 10, 4); assert st.selected == 0
    st.set_focus(1); st.scroll_active(2, 5, 10, 4, 10, 4); assert st.focus == 1 and st.detail_scroll == 2
    st.set_focus(0); st.move_selection(3, 5); assert st.selected == 3 and st.detail_scroll == 0 and st.hex_scroll == 0
    st.jump_edge(True, 5, 10, 4, 10, 4); assert st.selected == len(samples) - 1
    q_opts = types.SimpleNamespace(iface="test0", proto=None, host="8.8.8.8", port=33434, count=None)
    assert len([r for ts, r in samples if parse(r).matches(q_opts)]) == 1
    class _FakeSock:
        def __init__(self, frames): self._it = iter(frames)
        def settimeout(self, _t): pass
        def recvfrom(self, _n):
            try: return next(self._it), None
            except StopIteration: raise TimeoutError()
    live = LiveCapture(_FakeSock([r for _, r in samples[:5]]), types.SimpleNamespace(iface="test0", proto=None, host=None, port=None, count=3))
    live.start()
    deadline = time.time() + 2.0
    while not live.done and time.time() < deadline:
        time.sleep(0.02)
    live.stop()
    assert live.done and live.error is None and live.queue.qsize() == 3
    ssh_frame = bytearray(samples[4][1])
    struct.pack_into("!H", ssh_frame, 36, 22)
    ssh_pkt = parse(ssh_frame)
    assert not ssh_pkt.matches(opts)
    opts.iface = None
    assert ssh_pkt.matches(opts)
    assert _disp_width("a한b") == 4 and _clip_cols("a한b", 2) == "a" and _disp_width(_pad_cols("한글", 5)) == 5
    with tempfile.TemporaryDirectory() as td:
        live_pcap = os.path.join(td, "live300.pcap")
        with closing(capture.PcapWriter(live_pcap)) as w:
            live300 = LiveCapture(_FakeSock([samples[4][1]] * 300), types.SimpleNamespace(iface="test0", proto=None, host=None, port=None, count=300), writer=w)
            live300.start()
            deadline = time.time() + 2.0
            while not live300.done and time.time() < deadline:
                time.sleep(0.01)
            live300.stop()
            st300 = TuiState("LIVE", "fake0", opts)
            live300.drain_to(st300, limit=256)
            live300.drain_to(st300)
        assert st300.stats.captured == len(read_pcap(live_pcap)) == 300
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
                curses.wrapper(CursesApp(state, live=live).run)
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
