import sqlite3
import time
from dataclasses import replace
from urllib.parse import quote

import pytest
from scapy.all import IP, TCP, Ether, Raw, wrpcap

from ids.__main__ import main
from ids.parse import Event, parse
from ids.rules import sqli

T = 1_700_000_000.0
ATTACK = "1 or 1=1"
FORM = "application/x-www-form-urlencoded"


def seg(data=b"", seq=1000, flags="PA", at=0.0, sport=40000, dport=80, src="10.0.0.3"):
    """One TCP packet from the client."""
    return Event(time=T + at, protocol="TCP", src=src, dst="10.0.0.2", size=60 + len(data),
                 src_port=sport, dst_port=dport, flags=flags, seq=seq, payload=data)


def get(value, name="q"):
    return f"GET /search?{name}={quote(value)} HTTP/1.1\r\nHost: v\r\n\r\n".encode()


def post(body, kind=FORM, length=None):
    length = len(body) if length is None else length
    return f"POST /login HTTP/1.1\r\nContent-Type: {kind}\r\nContent-Length: {length}\r\n\r\n{body}".encode()


def pieces(data, size, start=1001):
    return [seg(data[i:i + size], (start + i) % 2**32) for i in range(0, len(data), size)]


def run(*events):
    rule = sqli.SqlInjection()
    return [alert for event in events for alert in rule.check(event)]


# --- the alert ---

def test_parse_gives_the_sequence_number():
    packet = IP(src="10.0.0.3", dst="10.0.0.2") / TCP(seq=4294967290, flags="PA") / Raw(b"GET ")
    assert parse(Ether(bytes(Ether() / packet))).seq == 4294967290


@pytest.mark.parametrize("port", [80, 3000, 8080, 53, 31337])
def test_attack_on_any_port(port):
    [alert] = run(seg(get(ATTACK), dport=port))
    assert (alert.type, alert.severity, alert.src, alert.dst) == ("SQL_INJECTION", "HIGH", "10.0.0.3", "10.0.0.2")
    assert alert.reason == f"SQL found in a web request to port {port}"
    assert alert.evidence.startswith("value 'q', always-true test")


def test_normal_and_other_traffic_is_ignored():
    assert run(seg(get("shoes or boots")), seg(post("name=O'Brien"), sport=2)) == []
    assert run(seg(b"\x16\x03\x01 1 or 1=1")) == []  # not a web request
    assert run(Event(T, "UDP", "10.0.0.3", "10.0.0.2", 60, payload=get(ATTACK))) == []


def test_escape_codes_in_a_field_name_do_not_reach_the_terminal():
    [alert] = run(seg(get(ATTACK, "n%1b[2J" + "b" * 500)))
    assert alert.evidence.isascii() and alert.evidence.isprintable() and len(alert.evidence) < 100


# --- putting the pieces together ---

@pytest.mark.parametrize("start", [1001, 2**32 - 20])  # numbers restart at 0 after 2^32
@pytest.mark.parametrize("size, order", [
    (1, "straight"), (7, "straight"), (30, "straight"),
    (1, "repeated"), (7, "repeated"), (30, "repeated"),
    (3, "reversed"), (7, "reversed"), (30, "reversed"),
])
def test_attack_split_over_packets(size, order, start):
    parts = pieces(get(ATTACK), size, start)
    parts = {"straight": parts, "reversed": parts[::-1], "repeated": [p for p in parts for _ in "ab"]}[order]
    assert len(run(seg(flags="S", seq=(start - 1) % 2**32), *parts)) == 1


def test_piece_that_partly_repeats_old_data():
    data = get(ATTACK)
    assert len(run(seg(data[:20]), seg(data[10:], 1010))) == 1


def test_early_piece_sent_again_with_more_data():
    data = get(ATTACK)
    assert len(run(seg(flags="S", seq=999), seg(data[10:20], 1010), seg(data[10:], 1010), seg(data[:10]))) == 1


def test_request_sent_again_is_checked_once():
    assert len(run(seg(flags="S", seq=999), seg(get(ATTACK)), seg(get(ATTACK)))) == 1


def test_lost_packet_does_not_blind_the_rest_of_the_connection():
    first = get("shoes")
    after_gap = 1000 + len(first) + 500
    assert len(run(seg(first), seg(b"tail", after_gap, at=1), seg(get(ATTACK), after_gap + 4, at=30))) == 1


def test_a_second_gap_gets_its_own_5_seconds():
    data = get(ATTACK)
    a, b, c, d, e = (data[i:i + 10] if i < 40 else data[40:] for i in range(0, 50, 10))
    events = [seg(a, 1000), seg(c, 1020, at=1), seg(e, 1040, at=2), seg(b, 1010, at=5), seg(d, 1030, at=8)]
    assert len(run(*events)) == 1


# --- finding the requests ---

def test_two_requests_in_one_connection_and_in_one_packet():
    good, bad = get("shoes"), get(ATTACK)
    assert len(run(seg(good), seg(bad, 1000 + len(good)))) == 1
    assert len(run(seg(good + bad + good + bad))) == 2


def test_empty_line_before_a_request():
    assert len(run(seg(b"\r\n" + get(ATTACK)))) == 1
    assert len(run(seg(get("shoes") + b"\r\n" + get(ATTACK)))) == 1


def test_spaces_that_are_not_encoded():
    assert len(run(seg(b"GET /?q=1 or 1=1 HTTP/1.1\r\n\r\n"))) == 1
    assert len(run(seg(b"GET  /?q=1%20or%201=1 HTTP/1.1\r\n\r\n"))) == 1


def test_attack_in_the_path():
    [alert] = run(seg(b"GET /item/1%20or%201=1 HTTP/1.1\r\n\r\n"))
    assert "the path" in alert.evidence


def test_encoded_ampersand_does_not_cut_a_value():
    [alert] = run(seg(get("a&b=1 or 1=1")))
    assert "'q'" in alert.evidence


@pytest.mark.parametrize("data", [
    post("name=" + quote(ATTACK)),
    post("name=1+or+1=1"),
    post('{"name": "1 or 1=1"}', "application/json"),
    b"POST / HTTP/1.1\r\nContent-Type: " + FORM.encode() + b"\r\nTransfer-Encoding: chunked\r\n\r\n"
    b"b\r\nid=1 or 1=1\r\n0\r\n\r\n",
])
def test_attack_in_a_body(data):
    assert len(run(seg(data))) == 1
    assert len(run(seg(data + get(ATTACK)))) == 2  # the end of the body was found correctly


@pytest.mark.parametrize("gap", ["", "  ", "\t"])
def test_white_space_after_content_length(gap):
    data = post("id=1 or 1=1").replace(b"Content-Length: ", b"Content-Length:" + gap.encode())
    assert len(run(seg(data))) == 1


# --- requests that never finish, and the 8 KB limit ---

def test_address_is_checked_before_the_body_arrives():
    data = get(ATTACK).replace(b"Host: v", b"Content-Length: 5000")
    assert len(run(seg(data), seg(b"a=1", 1000 + len(data)), seg(seq=1003 + len(data), flags="FA"))) == 1


@pytest.mark.parametrize("flags", ["FA", "R"])
def test_unfinished_body_is_checked_when_the_connection_closes(flags):
    data = post("id=1 or 1=1", length=90000)
    assert run(seg(data)) == []
    assert len(run(seg(data), seg(seq=1000 + len(data), flags=flags))) == 1
    assert len(run(seg(data, flags="FPA"))) == 1


def test_unfinished_body_is_checked_at_8_kb():
    data = post("id=1 or 1=1&x=" + "a" * 8192, length=90000)
    assert len(run(seg(data, flags="FPA"))) == 1  # once, although it is also closed
    assert len(run(*pieces(data, 1400))) == 1


def test_only_the_first_8_kb_of_a_request_is_checked():
    assert len(run(seg(post("a=" + "b" * 7000 + " or 1=1")))) == 1
    assert run(seg(post("a=" + "b" * 9000 + " or 1=1"))) == []


def test_finished_requests_do_not_use_up_the_8_kb():
    big = post("a=" + "b" * 7000)
    last = get("c" * 1200) + get(ATTACK)
    assert len(run(seg(big[:-1]), seg(big[-1:] + last, 1000 + len(big) - 1))) == 1


@pytest.mark.parametrize("size", [1460, 20000])
def test_attack_at_the_start_of_a_very_long_address(size):
    data = b"GET /?q=1%20or%201=1&p=" + b"a" * 9000 + b" HTTP/1.1\r\n\r\n"
    assert len(run(*pieces(data, size))) == 1


# --- memory ---

def test_fake_connections_cannot_fill_memory():
    rule = sqli.SqlInjection()
    began = time.perf_counter()
    for n in range(100_000):
        rule.check(seg(b"POST /", sport=n % 60000, src=f"10.1.{n // 60000}.1"))
    assert len(rule.open) == 2000
    assert time.perf_counter() - began < 10


def test_early_pieces_cannot_fill_memory():
    rule = sqli.SqlInjection()
    rule.check(seg(flags="S", seq=0))
    for n in range(5000):
        rule.check(seg(b"a" * (1400 if n % 2 else 10), 100 + n * 1400))
    [conn] = rule.open.values()
    assert len(conn.early) <= 64 and sum(map(len, conn.early.values())) <= 8192


# --- cleaning and scoring ---

UNION = "x' UNION/**/SELECT name,password FROM users"
ATTACKS = [
    # always-true test
    "1 or 1=1", "' OR '1'='1", "' or ''='", "x' and 1=1 -- ", "' || 1=1-- -", "' || '1'='1", "1 && 1=1", "1 or (1=1)",
    "1or 1=1",
    # quote, then a comment that ends the value
    "admin'--", "admin' #",
    # delay
    "1;select pg_sleep(5)", "1 and sleep(5)", "1 or benchmark(10,md5(1))", "1; waitfor delay '0:0:5'",
    "1 or benchmark( 5000000 , md5(1))", "1 or benchmark(1e7,1)",
    "1 and benchmark(0xffffff,md5(1))", "1 and benchmark(5000*1000,md5(1))", "1 and benchmark((5000000),1)",
    "1 and benchmark(1.5e7,1)", "1 and benchmark(1e+7,1)", "1 and benchmark(~0,1)", "x') waitfor delay '0:0:5'",
    # second command
    "1; DROP TABLE users", "1;delete from users", "1; insert into a values(1)", "1; update users set admin=1",
    # patterns that only reach 5 points together
    UNION, "x' union all select null,null", "x' union distinct select a from b", "x' uNiOn(select null,1)",
    "1 union select * from information_schema.tables", "1 union select name from sqlite_master",
    "x' -- information_schema", "x' -- sqlite_master", "1 union select *",
    "x' union select(password),2 from users", "x' union select`password`,2 from users", "x' union select'a',2",
    "x' union select(password)from(users)", "x' union select`password`from users", "x' union(select(password)from(users))",
    "x' union select 1from users",
    # hidden by comments
    "1 /*!50000union*/ /*x*/select 1,2", "1 or/**/1=1", "1 union select '/*', password from users", "1 or /*!1=1*/",
    "1 or /*!50000 1=1*/", "1 or /**/ 1=1", "1 union/*a\nb*/select 1,2", "admin'-- /*x",
]
NORMAL = [
    "union select committee", "O'Brien", "select a colour from the list", "rock 'n' roll", "shoes or boots",
    "size=5 or size=6", "drop table tennis", "sleep(ing) bag", "how to sleep better", "update your settings",
    "C# and F#", "50% off", "it's 1 = 1", "https://a.b/c?d=e&f=g", "delete from basket", "a -- b", "Tom & Jerry's",
    "western union", "please select one, two or three", "insert into the slot", "black and white", "/* note */",
    "what is information_schema", "terms; conditions", "l'eau", "waiting for delay news", "3 or 4 = many",
    "'quoted' text", "the boys' -- and girls", "a door for 1=1", "1 or 1=10",
    "cpu benchmark (multi core)", "benchmark (2026 edition)", "selected, unused' -- option",
    '<a href="#top">Up</a> Please select a size from the list', "<a href='#top'>Up</a> Please select a size from the list",
    "student union select wherefrom it came",
    "a { background: url('#top') } select one, two",
]


def as_json(text):
    return post('{"user": "%s", "x": "y"}' % text.replace('"', '\\"'), "application/json")


@pytest.mark.parametrize("text", ATTACKS)
def test_attack(text):
    assert len(run(seg(get(text)))) == 1
    assert len(run(seg(get(quote(text))))) == 1  # encoded twice
    assert len(run(seg(post("a=" + quote(text).replace("%20", "+"))))) == 1  # forms write a space as +
    assert len(run(seg(as_json(text)))) == 1
    assert len(run(seg(f"GET /{quote(text, safe='')} HTTP/1.1\r\n\r\n".encode()))) == 1


@pytest.mark.parametrize("text", NORMAL)
def test_normal_request(text):
    assert run(seg(get(text)), seg(post("a=" + quote(text)), sport=2), seg(as_json(text), sport=3)) == []


@pytest.mark.parametrize("body", ["1+or+1=1", quote(UNION), quote(quote(UNION))])
def test_encoded_body_that_is_not_a_form(body):
    assert len(run(seg(post(body, "text/plain")))) == 1


def test_json_quote_after_a_comment_ends_the_value():
    [alert] = run(seg(as_json("admin'--")))
    assert alert.evidence == """the body, query cut off: '\\'--"'"""


def test_json_colour_is_not_a_comment():
    assert run(seg(post('{"color":"#fff","label":"Select a colour from the list"}', "application/json"))) == []


@pytest.mark.parametrize("gap", ["%09", "%0a", "%0d%0a", "%0b", "%20%20%20"])
def test_other_white_space(gap):
    assert len(run(seg(f"GET /?q=1{gap}union{gap}select{gap}1,2 HTTP/1.1\r\n\r\n".encode()))) == 1


def test_three_times_encoded_is_a_known_miss():
    assert run(seg(get(quote(quote(UNION))))) == []


# --- what the alert shows ---

@pytest.mark.parametrize("text, shown", [
    ("1 or 1=1", "always-true test: 'or 1=1'"),
    ("1; drop table a", "second command: '; drop table'"),
    ("1 union select a, b", "union select, select columns: 'union select'"),
    ("x' or 739201=739201", "or ...=..."),
    ("' or 'hunter2'='hunter2", "always-true test"),
    ("x;update hunter2 set", ";update ... set"),
    ("1 or benchmark(0x739201, 1)", "benchmark(...,"),
    ("x'#hunter2 select a, b", "'#..."),
    ("x' -- hunter2 union select a, b", "union select"),
])
def test_only_sql_words_are_shown(text, shown):
    for data in (get(text), post('{"password":"%s"}' % text, "application/json")):
        [alert] = run(seg(data))
        assert shown in alert.evidence and "hunter2" not in alert.evidence and "739201" not in alert.evidence


@pytest.mark.parametrize("name, word", [
    ("password", "pass"), ("user_PWD", "pw"), ("p%61ssword", "pass"), ("p%2561ssword", "pass"), ("api_token", "token"),
    ("client_secret", "secret"), ("ApiKey", "key"), ("oauth", "auth"), ("PHPSESSIONID", "session"),
])
def test_values_of_secret_fields_are_hidden(name, word):
    for data in (get("1 or 1=1", name), post(f"{name}=1 or 1=1")):
        [alert] = run(seg(data))
        assert alert.evidence == f"secret value '{word}', always-true test: (hidden)"


@pytest.mark.parametrize("body", [
    '{"password":"\' or \'hunter2\'=\'hunter2"}',
    '{"q":"a=1","password":"\' or \'hunter2\'=\'hunter2"}',
    '{"password":"hunter2","q":"a=1 or 1=1"}',
    '{"p\\u0061ssword":"\' or \'hunter2\'=\'hunter2"}',
    "data=" + quote('{"password":"\' or \'hunter2\'=\'hunter2"}'),
    "data=" + quote(quote('{"password":"\' or \'hunter2\'=\'hunter2"}')),
    "password=a&b=' or 'hunter2'='hunter2",  # the password holds an unencoded &
    "note=' or \"hunter2\"=\"hunter2",
])
def test_passwords_are_never_shown(body):
    # As a form, some of these are cut at their "=" and are missed, so only one alert is certain.
    alerts = run(seg(post(body)), seg(post(body, "application/json"), sport=2))
    assert alerts and not any("hunter2" in alert.evidence + alert.reason for alert in alerts)


def test_evidence_is_short_and_escaped():
    [alert] = run(seg(get("1; update \u202e\u00e9" + "\u00e9" * 60 + " set 1 or 1=1 \x1b[2J", "n%1b[2J" + "b" * 500)))
    assert alert.evidence.isascii() and alert.evidence.isprintable() and len(alert.evidence) < 250


# --- slow input ---

@pytest.mark.parametrize("text", [
    "/*", "/* ", "*/", "/*!1", "union ", "union select ", "union((((", "select ", "select a", "select a,", "or ", "or 1",
    "or '", "'", "' ", "'--", "#", "; ", ";update ", "sleep ( ", "%25", "&a=", "a=b&", "(", "1", " ",
])
def test_hostile_8_kb_is_fast(text):
    body = (text * 8192)[:8000]
    for data in (post(body), post(body, "text/plain"), post(quote(body)[:8000])):
        times = []
        for _ in range(3):
            began = time.perf_counter()
            run(seg(data))
            times.append(time.perf_counter() - began)
        assert min(times) < 0.1


# --- found by the independent review ---

@pytest.mark.parametrize("length", ["0000000011", "0" * 5000 + "11", "11"])
def test_zeros_before_the_length_do_not_hide_the_body(length):
    assert len(run(seg(post("id=1+or+1=1", length=length)))) == 1


@pytest.mark.parametrize("length", ["1234567890", "9" * 5000])
def test_a_huge_length_does_not_hide_the_body(length):
    request = post("id=1+or+1=1", length=length)
    assert len(run(seg(request), seg(seq=1000 + len(request), flags="FA"))) == 1


@pytest.mark.parametrize("start", [1001, 2**32 - 20])
def test_close_that_arrives_before_the_last_piece(start):
    data = get(ATTACK)
    syn = seg(seq=(start - 1) % 2**32, flags="S")
    first, middle, last = (seg(data[a:b], (start + a) % 2**32) for a, b in ((0, 20), (20, 30), (30, None)))
    last = replace(last, flags="FPA")  # the last data and the close in one packet
    assert len(run(syn, first, last, middle)) == 1
    close = seg(seq=(start + len(data)) % 2**32, flags="FA")
    rule = sqli.SqlInjection()
    found = [alert for event in (syn, first, close, seg(data[20:], (start + 20) % 2**32)) for alert in rule.check(event)]
    assert len(found) == 1 and not rule.open  # and the finished connection is forgotten


def test_a_reset_closes_at_once():
    rule = sqli.SqlInjection()
    for event in (seg(get("shoes")), seg(seq=5000, flags="R")):
        rule.check(event)
    assert not rule.open


def test_the_quietest_connection_is_removed_first(monkeypatch):
    monkeypatch.setattr(sqli, "MAX_TRACKED", 2)
    data = get(ATTACK)
    head, rest = data[:20], data[20:]
    # 1 is used again after 2, so 3 pushes out 2
    events = [seg(head, sport=1), seg(head, sport=2), seg(rest[:3], 1020, sport=1), seg(head, sport=3)]
    assert len(run(*events, seg(rest[3:], 1023, sport=1))) == 1
    assert run(*events, seg(rest, 1020, sport=2)) == []


def test_waiting_longer_than_5_seconds_ends_the_wait():
    data = get(ATTACK)
    def late(at):
        return run(seg(data[:20]), seg(data[30:], 1030, at=0), seg(data[20:30], 1020, at=at))
    assert len(late(4.9)) == 1
    assert late(5.1) == []


def test_only_the_first_8_kb_of_an_address_is_checked():
    assert run(seg(f"GET /?a={'b' * 8200}&q={quote(ATTACK)} HTTP/1.1\r\n\r\n".encode())) == []


def test_many_small_values_are_skipped_quickly(monkeypatch):
    calls = []
    clean = sqli.clean
    monkeypatch.setattr(sqli, "clean", lambda value: calls.append(value) or clean(value))
    run(seg(b"GET /?a=b\n\n" * 100), seg(post("a=1&" * 2000), sport=2))
    assert not calls  # nothing in them can be SQL, so the slow part is not needed


# --- a request that follows one longer than 8 KB ---

@pytest.mark.parametrize("start", [1001, 2**32 - 20_000])
@pytest.mark.parametrize("size", [8800, 9000, 100_000])
def test_attack_after_an_oversized_request(size, start):
    data = post("a=" + "b" * size) + get("shoes") + get(ATTACK)
    assert len(run(*pieces(data, 1460, start))) == 1


def test_the_oversized_request_itself_is_checked_once():
    big = post(f"id={quote(ATTACK)}&a=" + "b" * 20_000)
    assert len(run(*pieces(big + get("shoes"), 1460))) == 1
    assert len(run(*pieces(big + get(ATTACK), 1460))) == 2


def test_packets_lost_inside_the_skipped_part_do_not_matter():
    parts = pieces(post("a=" + "b" * 50_000) + get(ATTACK), 1460)
    assert len(run(*parts[:10], *parts[20:])) == 1


def test_attack_that_waited_while_the_oversized_request_arrived():
    big = post("a=" + "b" * 8300)
    first, rest = seg(big[:8000]), seg(big[8000:8250], 9000)  # 8 KB is reached before the last bytes
    attack = seg(get(ATTACK), 1000 + len(big))
    assert len(run(first, attack, rest)) == 1


def test_a_false_huge_length_does_not_keep_the_connection_after_the_close():
    rule = sqli.SqlInjection()
    data = post("a=" + "b" * 9000, length=900_000_000)
    for event in (seg(data), seg(seq=1000 + len(data), flags="FA")):
        rule.check(event)
    assert not rule.open


# --- found by the second review ---

def test_close_after_a_lost_packet_still_checks_what_arrived():
    data = post("id=1 or 1=1&x=" + "a" * 3000)
    close = seg(seq=1000 + len(data), flags="FA")
    assert len(run(seg(data[:1400]), close)) == 1
    assert len(run(seg(data[:1400]), close, close, seg(data[1400:], 2400))) == 1  # late, not lost: still one


def test_an_early_close_is_checked_only_once(monkeypatch):
    calls = []
    check = sqli.check_unfinished
    monkeypatch.setattr(sqli, "check_unfinished", lambda conn: calls.append(1) or check(conn))
    data = post("a=" + "b" * 3000)
    close = seg(seq=1000 + len(data), flags="FA")
    run(seg(data[:1400]), *[close] * 50, *pieces(data[1400:1450], 1, 2400))
    assert len(calls) == 1  # or a flood of tiny packets could repeat the slow check


def test_a_new_gap_after_an_oversized_request_gets_its_own_5_seconds():
    big, data = post("a=" + "b" * 8300), get(ATTACK)
    after = 1000 + len(big)
    events = [seg(big[:8000]), seg(data[:20], after, at=0.1), seg(data[30:], after + 30, at=0.1),
              seg(big[8000:8250], 9000, at=4), seg(data[20:30], after + 20, at=5.5)]
    assert len(run(*events)) == 1


@pytest.mark.parametrize("first", ["", "x"])
def test_a_useless_length_does_not_hide_the_real_one(first):
    data = post("id=1+or+1=1").replace(b"Content-Length", f"Content-Length: {first}\r\nContent-Length".encode())
    assert len(run(seg(data))) == 1


# --- the whole pipeline ---

def test_replay_prints_and_stores_the_attack(tmp_path, capsys):
    def packet(data, sport):
        return (Ether() / IP(src="10.0.0.3", dst="10.0.0.2")
                / TCP(sport=sport, dport=8080, flags="PA", seq=1) / Raw(data))

    capture, database = str(tmp_path / "a.pcap"), str(tmp_path / "a.db")
    wrpcap(capture, [packet(get("shoes"), 1), packet(get("1; drop table alerts"), 2)])
    assert main(["replay", capture, "--db", database]) == 0
    printed = capsys.readouterr()
    assert printed.out.count("SQL_INJECTION") == 1
    assert "rule_errors=0" in printed.err
    db = sqlite3.connect(database)  # the table still exists: the attack was stored as text, not run
    [(kind, evidence)] = db.execute("select type, evidence from alerts").fetchall()
    db.close()
    assert kind == "SQL_INJECTION" and "drop table" in evidence
