"""SQL injection: SQL typed into an unencrypted web request, on any TCP port."""

import re
from collections import OrderedDict
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, unquote_plus

from ids.alerts import Alert

METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ")
MAX_REQUEST = 8192  # bytes checked per request, and bytes waiting per connection
MAX_EARLY = 64  # pieces waiting for an earlier one
MAX_TRACKED = 2000  # connections; fake ones must not fill memory
GAP_SECONDS = 5  # wait this long for a missing piece
WRAP = 2**32  # TCP sequence numbers start again at 0 here

HEADERS_END = re.compile(rb"\r?\n\r?\n")
CHUNKED = re.compile(rb"\ntransfer-encoding:[^\n]*chunked", re.I)
LENGTH = re.compile(rb"\ncontent-length:[ \t]*0*(\d+)", re.I)
FORM = re.compile(rb"\ncontent-type:[ \t]*application/x-www-form-urlencoded", re.I)

ALERT_POINTS = 5
# name -> (points, pattern). The text is already lower case, with single spaces.
PATTERNS = {
    "always-true test": (5, r"(?:(?<![a-z_])(?:or|and)\b|\|\||&&) ?\(? ?"
                            r"(?:(\d{1,20}) ?= ?\1\b|(['\"])(\w{0,20})\2 ?= ?\2\3)"),
    "query cut off": (5, r"['\"] ?(?:--|#)[ -]*$"),
    "delay": (5, r"\bsleep ?\( ?\d|\bpg_sleep ?\(|\bwaitfor delay\b"
                 r"|\bbenchmark ?\( ?(?:0x[\da-f]{1,16}|[(~+\d][\d.()*+/e~ -]{0,40}) ?,"),  # a number or a sum
    "second command": (5, r"; ?(?:drop table|delete from|insert into|update \w{1,64} set)\b"),
    "union select": (3, r"(?<![a-z_])union(?: all| distinct)?[ (]{1,5}select\b"),
    "list of tables": (3, r"\b(?:information_schema|sqlite_master)\b"),
    "quote and comment": (3, r"(?<![=(:])['\"] ?(?:--|#)[ -]*[^ -]"),
    "select columns": (2, r"\bselect\b ?(?:\*|null\b|[^,]{1,100},|.{1,200}?(?<![a-z_])from\b)"),
}
# Every alert needs one of these, so other values skip the slow part. % may hide any of them.
MAY_BE_SQL = re.compile(r"[%=#;]|--|select|sleep|benchmark|waitfor", re.I)
# In a body checked as one text, " belongs to JSON: it ends a value and never starts the SQL.
BODY_PATTERNS = PATTERNS | {
    "query cut off": (5, r"' ?(?:--|#)[ -]*(?:$|\")"),
    "quote and comment": (3, r"(?<![=(:])' ?(?:--|#)[ -]*[^ \"-]"),
    "select columns": (2, r"\bselect\b ?(?:\*|null\b|[^,\"]{1,100},|[^\"]{1,200}?(?<![a-z_])from\b)"),
}
COMMENT = re.compile(r"/\*(?!!).*?(?:\*/|$)")
COMMENT_MARKS = re.compile(r"/\*!(?:\d{5,6})?|/\*|\*/")  # MySQL runs the text inside /*!50000 ... */

SECRET_NAMES = ("pass", "pw", "token", "secret", "key", "auth", "session")
# May be part of a password: a word after a quote, a comment sign or "update", and long numbers.
PRIVATE = re.compile(r"((?:['\"] ?(?:--|#)[ -]*|['\"]|\bupdate ))\w+|\b0x\w+|\d{2,}")


@dataclass
class Connection:
    next: int  # sequence number of the next byte we need
    data: bytes = b""  # joined pieces of the request that is not finished yet
    early: dict[int, bytes] = field(default_factory=dict)  # sequence number -> piece
    gap_since: float = 0.0
    address_checked: bool = False
    end: int | None = None  # sequence number of the closing packet


class SqlInjection:
    def __init__(self):
        self.open = OrderedDict()  # (src, src port, dst, dst port) -> Connection

    def check(self, event) -> list[Alert]:
        if event.protocol != "TCP":
            return []
        key = (event.src, event.src_port, event.dst, event.dst_port)
        if "S" in event.flags:
            if "A" not in event.flags:  # the client's SYN: its data starts one number later
                self._track(key, Connection((event.seq + 1) % WRAP))
            return []

        found = []
        if event.payload:
            conn = self.open.get(key)
            if conn and conn.early and event.time - conn.gap_since > GAP_SECONDS:
                del self.open[key]  # the missing piece is lost
                conn = None
            if conn is None and event.payload.lstrip(b"\r\n").startswith(METHODS):
                conn = Connection(event.seq)
            if conn:
                self._track(key, conn)
                collect(conn, event)
                found, keep = check_requests(conn, event.time)
                if not keep:
                    del self.open[key]
        if conn := self.open.get(key):
            first_close = "F" in event.flags and conn.end is None
            if "F" in event.flags:
                conn.end = event.seq
            # The close can overtake the last pieces: wait until all data before it is here.
            closed = "R" in event.flags or conn.end is not None and not is_early(conn, conn.end)
            if closed or first_close:  # the missing piece may be lost, so check once without it
                late = check_unfinished(conn)
                if closed or late:
                    del self.open[key]
                found += late
        return [
            Alert(
                event.time, "HIGH", "SQL_INJECTION", event.src, event.dst,
                f"SQL found in a web request to port {event.dst_port}", evidence,
            )
            for evidence in found
        ]

    def _track(self, key, conn):
        self.open[key] = conn
        self.open.move_to_end(key)
        if len(self.open) > MAX_TRACKED:
            self.open.popitem(last=False)  # the connection that has been quiet longest


def collect(conn, event):
    """Add the event's data in the right place, or keep it until the missing piece arrives."""
    if is_early(conn, event.seq):
        if not conn.early:
            conn.gap_since = event.time
        waiting = sum(map(len, conn.early.values()))
        if len(conn.early) < MAX_EARLY and waiting + len(event.payload) <= MAX_REQUEST:
            # The same place can be sent again with more data: keep the longer piece.
            conn.early[event.seq] = max(conn.early.get(event.seq, b""), event.payload, key=len)
        return
    append(conn, event.seq, event.payload)
    if join_waiting(conn):
        conn.gap_since = event.time  # if pieces still wait, they wait for a new gap


def join_waiting(conn) -> bool:
    """Add the waiting pieces whose turn has come. Return whether there were any."""
    joined = False
    while ready := [seq for seq in conn.early if not is_early(conn, seq)]:
        append(conn, ready[0], conn.early.pop(ready[0]))
        joined = True
    return joined


def is_early(conn, seq) -> bool:
    # Numbers go round in a circle: less than half a circle ahead is "later", the rest is "seen".
    return 0 < (seq - conn.next) % WRAP < WRAP // 2


def append(conn, seq, piece):
    new = piece[(conn.next - seq) % WRAP:]  # cut off what we already have
    conn.data += new
    conn.next = (conn.next + len(new)) % WRAP


def check_requests(conn, now) -> tuple[list[str], bool]:
    """Check what has arrived. Return the evidence found, and whether to keep the connection."""
    found = []
    while True:
        conn.data = conn.data.lstrip(b"\r\n")
        if not conn.data.startswith(METHODS):
            # "GE" may still become "GET "; anything else is not a web request.
            return found, any(method.startswith(conn.data) for method in METHODS)
        if not conn.address_checked and b"\n" in conn.data:
            found += check_address(conn.data)
            conn.address_checked = True
        end = request_end(conn.data)
        missing = None if end is None else end - len(conn.data)
        if missing is None or missing > 0:
            if len(conn.data) < MAX_REQUEST:
                return found, True
            found += check_unfinished(conn)
            if missing is None:
                return found, False
            # Too long to collect, but its end is known: jump there, so the next request is not missed.
            conn.data, conn.address_checked = b"", False
            conn.next = (conn.next + missing) % WRAP
            if join_waiting(conn):
                conn.gap_since = now
            continue
        found += check_body(conn.data[:end])
        conn.data, conn.address_checked = conn.data[end:], False


def check_unfinished(conn) -> list[str]:
    if not conn.data.startswith(METHODS):
        return []
    address = [] if conn.address_checked else check_address(conn.data)
    return address + check_body(conn.data)


def request_end(data) -> int | None:
    """Where the first request ends (maybe after the data we have), or None if we cannot tell yet."""
    headers = HEADERS_END.search(data)
    if not headers:
        return None
    start = headers.end()
    if CHUNKED.search(data, 0, start):
        last = data.find(b"0\r\n\r\n", start)
        return None if last < 0 else last + 5
    length = LENGTH.search(data, 0, start)
    # Nine digits are far over the limit already, and int() refuses thousands of them.
    return start + int(length[1][:9]) if length else start


def check_address(data) -> list[str]:
    line = data[:MAX_REQUEST].partition(b"\n")[0].partition(b" ")[2]
    # Cut at the last " HTTP/", not at the first space: an attacker may leave spaces unencoded.
    target = (line.rpartition(b" HTTP/")[0] or line).strip().decode("utf-8", "replace")
    path, _, query = target.partition("?")
    return first_attack([("the path", unquote(path)), *named_values(query)], PATTERNS)


def check_body(request) -> list[str]:
    request = request[:MAX_REQUEST]
    headers = HEADERS_END.search(request)
    if not headers:
        return []
    body = request[headers.end():].decode("utf-8", "replace")
    if FORM.search(request, 0, headers.end()):
        return first_attack(named_values(body), PATTERNS)
    return first_attack([("the body", unquote_plus(body))], BODY_PATTERNS)


def named_values(text) -> list[tuple[str, str]]:
    # ascii() escapes control codes: an attacker chooses these names.
    return [
        (f"secret value '{word}'" if (word := secret_word(name)) else f"value {ascii(name[:40])}", value)
        for name, value in parse_qsl(text, errors="replace")
    ]


def secret_word(name) -> str | None:
    name = unquote(name).lower()
    return next((word for word in SECRET_NAMES if word in name), None)


def first_attack(values, patterns) -> list[str]:
    for where, value in values:
        points, names, match = score(value, patterns)
        if points >= ALERT_POINTS:
            shown = "(hidden)" if where.startswith("secret") else ascii(mask(match))[:80]
            return [f"{where}, {names}: {shown}"]
    return []


def score(value, patterns) -> tuple[int, str, str]:
    """Total points, the names of the patterns found, and the text matched by the strongest one."""
    best = (0, "", "")
    if not MAY_BE_SQL.search(value):
        return best
    for text in clean(value):
        hits = [(points, name, match[0]) for name, (points, pattern) in patterns.items()
                if (match := re.search(pattern, text))]
        total = sum(points for points, _, _ in hits)
        if total > best[0]:
            strongest = max(hits, key=lambda hit: hit[0])
            best = (total, ", ".join(name for _, name, _ in hits), strongest[2])
    return best


def clean(value) -> list[str]:
    """Two plain versions: without the comments, and with their text (inside quotes, /* is just text)."""
    text = " ".join(unquote(value).lower().split())  # the first decoding is already done
    versions = (COMMENT.sub(" ", text), text)
    return list({" ".join(COMMENT_MARKS.sub(" ", version).split()): None for version in versions})  # no repeats


def mask(match) -> str:
    return PRIVATE.sub(lambda found: (found[1] or "") + "...", match)
