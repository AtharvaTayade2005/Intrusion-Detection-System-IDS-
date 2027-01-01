# Step 4 plan: SQL injection rule

**Spec:** [design.md](design.md)

Status: approved by Atharva on 2026-12-30. Tasks 1 to 3 are built, tested and independently reviewed, and the rule is switched on (results in the README). Task 4 is done: the code and the quiz answers were explained. A second independent review of the fixes found 7 problems: 6 are fixed and 1 is a known limit.

This is one phase with four tasks (see Build order). The rules in `CLAUDE.md` win over the Phase workflow below: after each task, explain the code and wait for Atharva's OK before the next one, and commit or push only when asked. Work in `D:\Coding\Dev\IDS` itself, not in a worktree: a new worktree has no `.venv`.

## Phase workflow

<!-- phase-workflow: 2 -->

Every phase follows these steps, in a fresh session, on its own phase branch. When Superpowers is installed, load each named skill with the Skill tool at its step. A subagent that does a step loads that step's skill itself, and its brief says so: under `superpowers:subagent-driven-development`, each implementer subagent loads `superpowers:test-driven-development` and `superpowers:systematic-debugging`. Where a loaded skill hands off to branch finishing, do not follow that hand-off; continue with the next step of this workflow. Where a loaded skill says to stop and ask, to ask for consent or to wait for the human partner, the stop reasons below decide instead. Without Superpowers, follow each step as written.

1. Work in a git worktree for the phase branch (`superpowers:using-git-worktrees`); this step gives that skill's consent. Read the phase's done-check in section 8 of the validation report, when it has one. If the plan has a `## Parked findings` section that lists a finding from an earlier phase missing from `revised-plan.md` in the report's run directory, and the entry has no `Accepted:` line, the design update (step 10) has not run: stop and say so. Compared with `revised-plan.md` and `revised-spec.md`, these differences are expected: earlier phases merged into the plan branch, ticked task checkboxes (`- [ ]` to `- [x]`), entries added under `## Parked findings` (and its heading, if new), each with an `Accepted: <reason> (maintainer, <date>).` line, with no other change to that section, and a swapped block. A `Replaced on <date>` line under the `## Phase workflow` heading marks a swapped block; that swap is expected when it changes nothing outside that section and the section carries the marker. Lines under `Replaced on <date>`, such as a `Boundary tasks:` line, are part of the swap. Any other change, or a swap without the marker, needs reconciliation.
2. For each task with observable behavior, write the failing tests first and watch each fail for the expected reason (`superpowers:test-driven-development`): a unit test, plus an integration test when the task crosses a boundary (database, API, authentication, another service). Wording-only, configuration, version and changelog tasks, and fixes of that kind, skip the test-first rule. A task that the `Boundary tasks:` line approves without integration tests skips the integration test; a task it defers is not built until the maintainer schedules it: step 8 leaves its tests out, and the end-of-phase report lists it as deferred.
3. Write the minimal code that makes the tests pass, keep all tests green, then refactor. Repeat steps 2–3 for each task.
4. Review the phase with a fresh reviewer (`superpowers:requesting-code-review`), given the plan and spec paths and the report path named in the phase prompt. Round 1 reviews the phase's base..head range; when `superpowers:subagent-driven-development` ran the tasks, its final review is round 1. Later rounds review only the latest fix and the code it touches. The reviewer sets each finding's severity (Critical counts as High, Important as Medium, Minor as Low); the fixing session never re-rates.
5. Check each finding against the code before acting (`superpowers:receiving-code-review`). Close each Medium or High finding exactly one way: a real bug gets a failing test, a root-cause fix and a passing test; a wrong finding is rejected with evidence; a finding whose fix would change the design gets the smallest fix inside the design, or is parked. To park a finding, add a line under `## Parked findings` at the end of the plan (create the section if needed): `- Phase <id>: <finding>, <file:line>. Decision: <what>; why: <why>; cost if wrong: <cost>.` A security finding is never parked: when its fix would change the design, that is a stop reason. Only the design update (step 10) adds an `Accepted:` line to a parked entry, on the maintainer's choice, and never to a security finding.
6. Repeat steps 4–5 until no Medium or High finding remains. There is no round cap, including subagent-driven-development's per-task limit. If the same problem returns after a fix, or three fixes for one problem fail, stop patching and question the design (`superpowers:systematic-debugging`) without first waiting to discuss it. If the design is the cause, or the root cause still cannot be fixed, park the finding as step 5 does; the design update (step 10) then fixes it in a fixing phase or records the maintainer's acceptance. A stuck security finding is a stop reason. List Low findings without looping on them; the end-of-phase report asks the maintainer to fix or skip each one. A security finding is closed at any severity, Low included, and never listed for fix or skip.
7. For any failing test or unexpected behavior, find the root cause before fixing it (`superpowers:systematic-debugging`), then return to step 2.
8. Prove the phase is ready (`superpowers:verification-before-completion`): run the done-check, if any, and the full unit and integration suites, read the output, and claim only what it shows. If anything fails, go to step 7.
9. Run the code review and the security review once each on the final head, on the phase's base..head range only (in Claude Code, `/code-review high --max-findings all` and `/security-review`; in other hosts, an equivalent independent review). Name the range as each review's target; when a review cannot take it, would skip files in it (such as documentation that `/security-review` skips), or returns a result that cites nothing from it, run its procedure in a fresh read-only subagent on a saved diff of the range (`git diff --no-color --no-ext-diff --no-textconv --text <base>..<head>`), with every changed file in scope. Wait for each result. Close every confirmed finding as step 5 does, Low included, and every security finding at any severity; a non-security Low finding whose fix would change the design is not parked but listed for the maintainer to fix or skip, as step 6 lists Lows. A fix, including a line added under `## Parked findings`, is a commit that goes through steps 2–8: step 4 reviews only that commit, and the security review runs again on its diff only; the code review does not run again. Record what each review saw: the head it read, and each fix range with its reviewer.
10. Deliver the branch as the repository's rules define (for a plan branch, a PR into that branch). Never merge locally into a protected or plan branch. Push and open a PR only when the repository's rules or the maintainer authorize it; otherwise stop and report that the branch is ready. List parked findings first in the code review comment, and track each as the repository's rules allow. A later commit, base change or conflict fix goes through steps 2–8 on that change only, and the security review runs on that change only (targeted as step 9 says), unless the PR targets the default branch or the repository's rules require both full reviews again; after a rebase, the change is what differs between the two saved diffs, kept together in one file: `git diff --no-color --no-ext-diff --no-textconv --text <old-base>..<old-head>` and then the same command for `<new-base>..<new-head>` appended to the same file, where `<old-base>` is `git merge-base <old-head> <new-base>` (`git range-diff` can show changed Markdown as unchanged); and after a base merge, what `git show --remerge-diff --no-color --no-ext-diff --no-textconv --text <merge-commit>` shows for each base merge in that change; save that output and give each review the saved copy as its target. Do not run `superpowers:finishing-a-development-branch`. When a finding was parked, print this design-update prompt before the next phase's prompt (or alone, after the last phase), and mark the next phase's prompt as waiting for the design update, and for the new report's prompts when a finding gets a fixing phase: "Design update after Phase <id>: brainstorm the parked findings in the plan's `## Parked findings` with the maintainer. For each one the maintainer accepts, add `Accepted: <reason> (maintainer, <date>).`; for the others, update the spec and plan with a fixing phase, add `Fixing task: Task <n>.` and validate the remaining phases as a phase-only validation. Land the changes as the repository's rules define (for a plan branch, a docs PR into that branch). Do not start the next phase until they land."

Stop reasons: ask the maintainer only when the next step is destructive, is a security-sensitive action (such as changing access rules or secret handling; not every step of a security-sensitive phase), needs an approval or authorization not already given (such as a merge, an install or another outside effect), or the plan is too broken to follow (including an environment that cannot run a required check). The stops in steps 1, 5 and 6 are cases of these: a design update, or a design change for a security finding, needs the maintainer's approval, and any further fix of a stuck security finding is a security-sensitive action. Otherwise decide, record the decision and continue. When a phase prompt carries the older pause sentence, these stop reasons govern.

A docs-only phase skips step 2's test-first rule. Its step 9 runs the reviews the repository's rules require for docs-only changes.

## Goal

Raise a `SQL_INJECTION` alert (severity `HIGH`) when an unencrypted web request, on any TCP port, contains SQL that looks like an attack. An alert means "someone tried", not "the database was broken into".

## Data flow

```text
Event (TCP with data) -> collect the pieces of one request -> split into path and values
   -> decode, clean -> score each value -> 5 points or more: Alert -> alerts.py (unchanged)
```

1. **Recognise.** The first data of a connection must begin with `GET `, `POST `, `PUT `, `PATCH `, `DELETE `, `HEAD ` or `OPTIONS `. No port list. Empty lines before the word are skipped. The client's SYN is remembered (its number + 1 is where the data starts), so a first piece that arrives late or holds only `GE` is still recognised. A connection with no SYN seen starts at the first piece that begins with one of these words. Any other data: forget the connection.
2. **Collect.** One entry per (source, source port, destination, destination port).
   - Order the pieces by TCP sequence number, which restarts at 0 after 2^32. Data already seen is ignored, also when a piece only partly repeats it.
   - Pieces that arrive too early wait: at most 64 pieces and 8 KB per connection. If the gap is still open 5 seconds later (packet time), forget the entry and start again at the next piece that begins with a request word. Without this, one lost packet would hide the rest of the connection.
   - The headers end at the first empty line. The body length comes from `Content-Length`, with any spaces or tabs after the colon; a `chunked` body ends at `0\r\n\r\n`; otherwise there is no body.
   - Check the address as soon as the request line is complete, so a request that never finishes cannot hide it. Check the body when it is complete, at 8 KB, or when the client closes the connection (RST, or FIN once all data before it has arrived). If a FIN comes while data is missing, check what is there once: with an attack in it, alert and forget the entry, otherwise wait. Each part is checked once.
   - Keep the entry after a request, because the next request can follow in the same connection or even in the same packet. Take finished requests out first; if one unfinished request then holds 8 KB, check what is there. If `Content-Length` says where it ends, skip to that sequence number and read the next request there; otherwise forget the entry. (Skipping added on 2026-12-31, approved by Atharva after the review.) Only the first 8 KB of any request is checked, also when it arrives in one large piece. An address longer than 8 KB is cut there and still checked.
3. **Split.** Check the path, each URL value and each form value separately. Any other body, such as JSON, is checked as one text. Cookies and other headers are not checked. Split before decoding, so an encoded `&` does not cut a value in two.
4. **Clean.** URL-decode at most twice (in values and bodies, `+` is a space the first time), make lower case, turn `/* ... */` into a space, turn every run of spaces, tabs and line breaks into one space. Keep `--` and `#`, which the score needs. MySQL runs the text inside `/*! ... */`, so there only the markers go, not the text. Score a second version in which all comment markers go but all text stays, and use the higher score: `'/*'` inside quotes is text, not a comment.
5. **Score.** Add the points of every pattern found in one value. 5 or more raises at most one alert per request part (address or body). In a body checked as one text, `"` belongs to JSON: only `'` counts as the quote before a comment, a `"` right after the comment also ends the value, and the text after `select` stops at a `"`.

| Pattern | Points | Why |
|---|---|---|
| Always-true test: `or 1=1`, `or 'a'='a'`, `or ''='` (the last quote may be missing, as in `' or '1'='1`), and the same with `and`, `\|\|` or `&&` | 5 | Almost never typed by accident |
| Quote, then a comment that ends the value: `admin'--`, `admin' #` | 5 | Skips the password check of a login |
| Delay: `sleep(5)`, `benchmark(10,` (also a hex number or a sum), `pg_sleep(`, `waitfor delay` | 5 | Used when the page shows no result |
| Second command: `; drop table`, `; delete from`, `; insert into`, `; update x set` | 5 | Changes or destroys data |
| `union select`, `union all select`, `union distinct select`, `union(select` | 3 | Also ordinary words: "union select committee" |
| `information_schema`, `sqlite_master` | 3 | Reads the list of tables |
| Quote, then a comment with more text after it (not straight after `=`, `(` or `:`, as in `href="#top"`) | 3 | May cut off the rest of the query |
| SQL shape after `select`: a comma list, `*`, `null` or `from` | 2 | Makes `union select` real SQL |

Points are starting values, tuned with the normal requests in the tests. Text of any length inside a pattern gets a limit (at most 200 characters).

**The alert:** `src` is the client, `dst` the server's IP without the port.

```text
why: SQL found in a web request to port 8080
evidence: value 'q', always-true test: 'or 1=1'
```

The field and pattern names stand in the evidence, not in the reason: for a repeat, `store.py` updates the reason but keeps the first evidence, so they would stop matching.

## Changes

| File | Change |
|---|---|
| `ids/parse.py` | Add `seq: int = 0` to `Event` and fill it from `tcp.seq`. It is missing today, and pieces cannot be ordered without it |
| `ids/rules/sqli.py` | New: `SqlInjection.check(event) -> list[Alert]`, plus helpers to collect, clean and score. Python's `urllib.parse` does the splitting and decoding |
| `ids/__main__.py` | Add `SqlInjection()` to `rules` in `watch()` |
| `lab/attacks/sqli.py` | New: 5 normal, then 8 hostile requests, target fixed to `victim` port 80 (the only open port in the lab; other ports are covered by the tests) |
| `tests/test_step4.py` | New, written before the code |
| `docs/design.md`, `README.md`, `CLAUDE.md` | Update after the tests pass |

No new library and no database change.

## Security plan

| Threat | Control | Test |
|---|---|---|
| Many unfinished requests fill memory | At most 8 KB collected and 8 KB (64 pieces) waiting per connection, 2,000 connections at once (at most about 32 MB of data), quietest removed first | 100,000 fake connections; 5,000 early pieces in one connection |
| A slow pattern freezes the sensor | Simple patterns, 8 KB limit, each part checked once | Hostile 8 KB strings (repeated `/* `, `union select `, `select a`, quotes, `%25`), each under 0.1 s (best of three runs) |
| Passwords leak into `ids.db` | Only the text matched by the pattern with the most points is kept, at most 80 characters, and everything in it that can be part of a password is shown as `...`: words inside quotes or after a comment sign, numbers of two or more digits, hex numbers, and the table name after `update`. Only SQL words and at most a single digit or sign are left. When the name of a URL or form field also contains `pass`, `pw`, `token`, `secret`, `key`, `auth` or `session` (after decoding, upper or lower case), the evidence says `(hidden)` and shows only that word, not the full name | Attack typed into a password field, as a form, as JSON, as JSON sent with the form type, and as JSON inside a normal field; a password cut at an unencoded `&`; `or 739201=739201` and `;update hunter2 set` |
| Control codes in the request change the terminal | Evidence and field names are escaped with `ascii()`; names are cut to 40 characters | Request with escape codes in the name and the value |
| SQL in the request reaches our own database | Already covered: parameterised queries in `store.py` | Store a real attack string |
| Attack split over packets | Pieces are joined before checking | Split (also into 1-byte pieces), swapped and repeated pieces; a lost packet, then an attack |
| Attack hidden by encoding or comments | Two decodes, comments removed | `%2527`, `UNION/**/SELECT`, `/*!50000union*/`, `+` for spaces |
| A harmless request longer than 8 KB hides the next one | Its end is known from `Content-Length`, so the code skips to it | Bodies of 8 KB to 100 KB, then an attack, also with lost packets in the skipped part |
| A request that never finishes hides the attack | The address is checked before the body arrives | False `Content-Length` |

## Known limits

- HTTPS, HTTP/2 and HTTP/3 are not read, nor is traffic inside one computer (`localhost`).
- Missed: attacks after the first 8 KB, in cookies or headers, encoded three times, compressed, split over several values, in field names, in JSON backslash codes (`\"`, `\n`, `\t`, `\u`), or in other SQL: `or true`, `or 2>1`, `order by 5--`, `' union select 1--`, `extractvalue(...)`, and second commands that are not in the table, such as `; exec` or `; drop database`. Also missed: the same test written differently (`or 1 like 1`, `or(1)=(1)`, `or -1=-1`, `or 'a b'='a b'`), `sleep(.5)`, `benchmark(@a,1)`, and SQL cut by a `--` or `#` comment and a new line (`or-- x`, new line, `1=1`).
- Missed: attacks by someone who sends the IDS misleading packets (forged closing packets, overlapping pieces with different content, IP fragments, or enough new connections to push a request that is split over packets out of memory).
- Missed: attacks in `chunked` bodies that are split over chunks or placed after a `0` and an empty line. The field name can include the chunk size.
- Missed: a comment that ends a value in multipart (file upload) or XML bodies.
- Missed: other request words such as `PROPFIND`, a value without a name (`?1 or 1=1`), more than 64 pieces waiting out of order, and pieces sent out of order more than 5 seconds apart.
- Missed: a request sent inside the opening packet (TCP Fast Open).
- Checked late or never: a body with a false length, if the client keeps the connection open. Later requests in that connection are missed too, if the server ignores the false length.
- Missed: requests with lost packets, and complete requests that wait behind a lost packet when the connection closes or the 5 seconds pass. Likely when the sensor is overloaded.
- Missed: a request that starts in the middle of a packet, after a request longer than 8 KB whose end is not known (`chunked`, or headers alone over 8 KB).
- Counted twice: an attack whose packet is sent again after the connection has closed.
- Counted too few: when the closing packet overtakes other data and an attack is already found, the rest of that connection is not read. The alert is still raised.
- Missed: requests after a `chunked` body that ends with extra headers (trailers).
- Missed: a new connection that uses the same ports again, if the sensor saw neither the old close nor the new opening packet.
- A flood of packets filled with tiny web requests costs several milliseconds per packet, so it can overload the sensor.
- False alarms: text such as `sleep (8 hours)`, pages where people discuss SQL, such as forums and SQL courses, and rare sentences such as "student union select committee, 2026" (a comma or "from" after "select" makes 5 points).
- Forged source addresses can create one alert per packet. Merging does not help then, and `ids.db` grows until the next start deletes old alerts.
- A badly formed request can put part of a value into the field name, which is shown.
- Repeats from one attacker to one target within 60 s become one alert, which shows only the first field and pattern.

## Build order

Run the tests with `.\.venv\Scripts\python -m pytest -q`. In each task, write the tests first and see them fail.

### Task 1: sequence number and collecting requests

`ids/parse.py`, `ids/rules/sqli.py`, `tests/test_step4.py`. Include only the always-true pattern, so that these tests can see an alert (use `1 or 1=1`); Task 2 adds the rest. Tests: sequence number read from a packet; any port (80, 3000, 8080, 53, 31337); pieces of 1, 7 and 30 bytes, in order and repeated, pieces of 3, 7 and 30 bytes in reverse order, all also across the restart at 2^32; a request sent again is checked once; two requests in one connection and in one packet; an empty line before a request; finished requests not counted in the 8 KB; form, JSON and simple `chunked` bodies; false `Content-Length`, and one with no space, two spaces and a tab after the colon; close and 8 KB, also nothing found after 8 KB; an attack at the start of an address longer than 8 KB; lost packet; memory limits.

### Task 2: cleaning, scoring and masking

`ids/rules/sqli.py`, `tests/test_step4.py`. Tests: every pattern in the table, and `' or '1'='1`, each also encoded twice, with `+` for spaces and inside JSON; `%09` and `%0a` as spaces; at least 20 normal requests, each as a URL value, a form and JSON, plus `{"color":"#fff","label":"Select a colour from the list"}`; hidden values; escaped and short evidence; hostile 8 KB strings.

### Task 3: pipeline, lab, Wi-Fi and speed

1. Add the rule in `ids/__main__.py`. Test: `replay` of a pcap with `1; drop table alerts` to port 8080 prints `SQL_INJECTION` and stores it, and the table still exists.
2. Lab. All lab attacks have the same source and target, so they merge into one alert. The proof is its count, 8 hostile requests, together with its evidence: the normal requests go first, so a false alarm would show there.

   ```powershell
   docker compose -f lab/compose.yaml down
   docker compose -f lab/compose.yaml up -d --build
   Start-Sleep 10
   docker compose -f lab/compose.yaml exec attacker python attacks/sqli.py
   docker compose -f lab/compose.yaml exec sensor python -m ids alerts --last 24h --db /data/ids.db
   docker compose -f lab/compose.yaml down
   ```

   Expected: one `SQL_INJECTION` alert with `repeated x8` and the evidence `or 1=1`, the first hostile request.
3. Wi-Fi: `.\.venv\Scripts\python -m ids run --iface "Wi-Fi" --seconds 45` during normal browsing. Expected: no `SQL_INJECTION` and `rule_errors=0`. Most browsing is HTTPS, so this proves little; the normal requests in the tests matter more.
4. Speed: make one pcap of 5,000 packets (500 connections with 8 normal requests each), run `replay` on it five times without and five times with the rule, and compare the middle values.
5. Update `docs/design.md` (step 4 done, limits, and that masking happens in the rule, not in `alerts.py`), `README.md` (status, rule, limits, lab command and result, test count, speed, and that a source address can be forged) and `CLAUDE.md` (lab command, security table).

### Task 4: explain and quiz

Finish the line-by-line explanation, then a short quiz.

**Undo:** remove `SqlInjection()` from the list in `ids/__main__.py`. Nothing else depends on it, and no stored data changes shape.

## Done when

- Every attack in the tests raises `SQL_INJECTION`, one of them from a saved pcap, and the lab shows `repeated x8`.
- At least 20 normal requests raise nothing, including "union select committee", "O'Brien" and "select a colour from the list".
- Every test in the security table passes, and the 55 existing tests still pass.
- The speed difference is measured and written in the README.
