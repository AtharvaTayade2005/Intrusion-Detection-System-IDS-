# Step 5 plan: DNS tunnelling rule

**Spec:** [design.md](design.md)

Status: approved by Atharva on 2027-01-01. Tasks 1 and 2 are built and tested, and the rule is switched on (results in the README). Task 3: the independent review is done and its findings are fixed or listed under Known limits, and the quiz is done. The fixes had no second review.

## Goal

Raise a `DNS_TUNNEL` alert (severity `HIGH`) when one device sends many strange names under one domain, such as `c2VjcmV0.evil.com`. An alert means "this looks like hidden data", not proof of theft.

## Decisions (Atharva, 2027-01-01)

| Question | Choice |
|---|---|
| When to alert | Two of three signs |
| Slow tunnels | 60 seconds only; slow ones are a known limit |
| Trusted domains | Own list in `config.toml`, empty at first |
| What an alert shows | Domain and numbers only, never a hidden name |

## Data flow

```text
Event with dns_queries, to port 53 -> split name into hidden part + domain -> skip trusted domains
   -> remember the newest 30 different names per (device, domain) for 60 s -> two of three signs: Alert
```

1. **Split.** `c2VjcmV0.evil.com` becomes `c2VjcmV0` and `evil.com`. The domain is the last two parts, or the last three for endings such as `co.in`, `ac.in` and `co.uk` (a two-letter country after `co`, `com`, `net`, `org`, `ac`, `gov`, `edu`, `gen`, `firm`, `ind`, `nic`, `res`, `go`, `ne`, `or`). Lower case first, because some resolvers mix capitals on purpose. Names with no hidden part are ignored, and so are normal IPv6 reverse lookups (single hex digits before `ip6.arpa`), which are long and normal. Other `.arpa` names are checked.
2. **Remember.** Only different names count, so a repeated question adds nothing.
3. **Judge,** once there are at least 10 different names:

| Sign | Starting value |
|---|---|
| Many | 30 different names in 60 s |
| Long | Hidden part is 30 characters or more on average |
| Random | Entropy of 3.6 or more on average (entropy measures how evenly mixed the characters are) |

The names of 30 characters or more are also judged on their own, so short decoy names cannot pull the averages down (added after the review).

The minimum of 10 is an addition to the design. Long and random usually come together, so without it one strange name from a cloud service would raise an alert.

**Why these values.** Measured on made-up names, not on real traffic:

| Names | Average length | Average entropy |
|---|---|---|
| Normal short (`www`, `mail`) | 8 | 2.5 |
| Normal cloud style | 20 | 3.5 |
| Hidden data, base32, 20 bytes | 32 | 4.2 |
| Hidden data, hex, 16 bytes | 32 | 3.6 |
| English text written in hex | 60 | 3.1 |

Entropy alone cannot separate them: text in hex scores lower than normal cloud names. That is why two signs are needed. Checked on 2 minutes of real Wi-Fi traffic (244 questions): no domain had more than 5 different names, so the minimum of 10 was never reached. Single names did reach an average length of 35 and an entropy of 3.75, which shows that the minimum is needed. The sample is too small to tune the values further.

**The alert:** `src` is the device that asked, `dst` is the domain.

```text
[HIGH] DNS_TUNNEL  10.0.0.3 -> evil.com
  why: 10 different names under one domain within 60 s
  evidence: long and random names, average length 48, entropy 4.4
```

## Changes

| File | Change |
|---|---|
| `ids/rules/dns_tunnel.py` | New: `DnsTunnel().check(event) -> list[Alert]`; Task 2 adds the trusted list |
| `ids/parse.py` | Skip a broken question instead of the whole packet, so junk bytes cannot hide a good question (found while testing). Read every DNS message in a TCP packet, and count unreadable UDP questions as malformed (found in the review) |
| `ids/config.py`, `config.example.toml` | Optional `[dns]` section with `safe_domains = []` |
| `ids/__main__.py` | Add the rule and pass it the list |
| `lab/attacks/dns_tunnel.py` | New: normal names, then made-up text hidden in names, sent only to `victim` |
| `tests/test_step5.py` | New, written before the code |
| `README.md`, `docs/design.md`, `CLAUDE.md` | Update after the tests pass |

No new library and no database change.

## Alternatives

- **Public Suffix List** to find the domain exactly: a large file that needs updates. The short list covers the common endings. A missing ending groups too many names together, and the trusted list then accepts that ending. See also Known limits.
- **Machine learning on names:** needs labelled data and is harder to explain. Step 7 is the place for ML.

## Security plan

| Threat | Control | Test |
|---|---|---|
| Fake devices or domains fill memory | 2,000 (device, domain) pairs, 30 names each, quietest pair removed | 100,000 fake pairs |
| Stolen data saved in `ids.db` | Domain and numbers only | A secret hidden in a name is not in the alert |
| Control codes in a domain change the terminal | `ascii()`, and at most 80 characters | Domain with escape codes |
| A typo in the trusted list switches detection off | Wrong type, unknown key, or a whole ending such as `com` or `co.in` stops the start | Each wrong setting |
| `notgoogle.com` passes as trusted `google.com` | Match the whole domain or `.` + domain | That name |
| Flood of questions slows the sensor | At most 30 short names judged per question | 10,000 questions, time limit |

## Known limits

- DNS over HTTPS or TLS is encrypted, so it is not seen. Many browsers use it.
- Missed: slow tunnels (fewer than 10 names in 60 s), names that are neither long nor random, data spread over many domains, and DNS on ports other than 53.
- Missed: questions split over several TCP packets, data hidden only in the answers, and questions marked as answers or with a false count of 0, which only a server run by the attacker would accept.
- Missed: a tunnel with three or more short decoys for each data name. They fill the 30 remembered places. A patient attacker can always avoid this rule.
- Missed: data written as single hex digits under `ip6.arpa`, like a real reverse lookup.
- Missed: a domain such as `net.xx`, where the attacker owns a shared ending under a two-letter country. With two data parts, the second one can also appear in the alert as part of the domain.
- Missed: questions split into IP fragments, and names with more than 20 compression jumps (Scapy cuts them short). More than 100 questions in one UDP packet are not read, but are counted as malformed.
- A trusted domain is never checked. Trusting a shared service such as `cloudfront.net` also trusts any attacker who uses it.
- False alarms: services that put long random codes in names, such as antivirus and some content networks, and cloud machines that add a long ending to every name (Kubernetes, AWS).
- Source addresses can be forged.

## Build order

1. **Rule:** `dns_tunnel.py`, tests first. Then explain.
2. **Trusted list, pipeline, lab, Wi-Fi:** config, a replay test, the lab run, and a few minutes of normal browsing to check the values. Measure the speed. Then explain.
3. **Independent review,** fixes and a quiz.

Commit and push only when asked. **Undo:** remove the rule from the list in `ids/__main__.py`.

## Done when

- The lab and a saved capture each raise `DNS_TUNNEL`, and the normal names before the attack raise nothing.
- Base32, hex and text-in-hex tunnels are all caught, and each pair of signs has its own test.
- Every test in the security table passes, and the 290 existing tests still pass.
- False alarms on normal browsing are counted and written in the README.
