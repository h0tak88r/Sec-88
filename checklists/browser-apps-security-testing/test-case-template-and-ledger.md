---
description: >-
  The case-card template, oracle definitions, controls checklist, regression
  ledger and evidence layout.
---

# Test-Case Template, Controls and Regression Ledger

Everything on the module pages follows one **case-card** format, and every result goes into one **ledger**. This page defines both so you can add your own cases and so results from different sessions line up.

## Case-card template

Copy this block to add a case to your own notes. Required fields are marked **\***.

```
ID*                : <MODULE>-<NN>
Title*             : <what is wrong, in one line>
Why it works*      : <the single root-cause sentence — which check is missing/misplaced>
Attacker / gesture*: <W|F|L|A|N|C|P> · <G0|G1|G2|G3>
Class              : <CWE or class name>
Preconditions      : <install state, login state, settings — must match a stock configuration>
Steps*             : 1. … 2. … 3. …   (launch string or hosted page; every step reproducible)
Payload skeleton   : <with placeholders only: <attacker-host>, <victim-origin>, <scheme>, <bundle-id>>
Mutation axes      : <sibling params, scheme variants, encodings, states>
Expected safe behaviour*: <what a correct implementation does>
Oracle*            : <cross-origin read | native result | execution-context beacon | header log | UI-vs-origin pair | external effect | hook trace>
Controls*          : negative: <benign value>  ·  positive: <call that should succeed>
Differential       : upstream browser / reference shell / previous release
Kill rules*        : <what makes this not a finding>
Impact framing     : <what to claim if it fires, and what NOT to claim>
Chains to          : <case IDs>
Evidence           : <launch string, listener line, video, version block>
Prior art          : <public reference or "no public reference collected">
```

**Writing rules for cards**

* One root cause per card. If two checks fail, write two cards.
* `Why it works` must name a _check_, not a symptom ("allowlist uses suffix match", not "bridge is insecure").
* Payloads use placeholders and benign markers (`navigator.sendBeacon`, marker strings) — never live exploit chains against real hosts.
* A card without an oracle or without kill rules is a note, not a test case.

## Oracles — quick definitions

| Oracle                   | Proves                                                                  | Captured by                                   |
| ------------------------ | ----------------------------------------------------------------------- | --------------------------------------------- |
| Cross-origin read        | A marker secret planted on a victim origin/account reached the attacker | Listener log line with the marker             |
| Native result            | A privileged call returned data / changed state / wrote a file          | Return value, file listing, server-side state |
| Execution-context beacon | Script ran in an origin different from where it was hosted              | Beacon JSON `origin`, `href`, `top`           |
| Header log               | Credentials or identifiers were sent to a host that should not get them | Listener request log with headers             |
| UI-vs-origin pair        | The security UI named origin X while Y controlled the content           | Screenshot + beacon with matching timestamps  |
| External effect          | Another app opened / a setting changed without the expected prompt      | Before/after screenshots, system log          |
| Hook trace               | Internal behaviour (supporting only)                                    | Instrumentation log — never the sole proof    |

## Controls — checklist

* [ ] **Negative control:** same case, benign value → no effect (rules out a broken harness or a default behaviour).
* [ ] **Positive control (for every "denied" result):** a call from a context that _should_ succeed → success (rules out testing a dead path).
* [ ] **Differential:** upstream browser at the same milestone; bare reference WebView shell.
* [ ] **Repeat:** three runs; record the rate for non-deterministic cases (UI races, AI).
* [ ] **State:** fresh install, default settings, logged in/out, private mode as relevant.
* [ ] **Stock device:** final repro with no instrumentation, no proxy CA, no jailbreak/root.

## Regression ledger

One row per case run. Keep it as a table in your notes (or a spreadsheet) so the **same matrix can be replayed on the next release** in minutes.

| Date           | App / build         | Engine string        | Case     | Launch string / PoC     | State              | Result                                                        | Oracle evidence               | Gesture | Notes / next            |
| -------------- | ------------------- | -------------------- | -------- | ----------------------- | ------------------ | ------------------------------------------------------------- | ----------------------------- | ------- | ----------------------- |
| `<YYYY-MM-DD>` | `<version (build)>` | `<engine/milestone>` | `EXT-02` | `<scheme>://open?url=…` | logged-in, private | `clean` / `lead` / `candidate` / `blocked` / `excluded-class` | `log line id / screenshot id` | `G0`    | `<sibling to try next>` |

**Result values**

* `clean` — oracle did not fire; negative and positive controls behaved. _This is a real result: write it down._
* `lead` — oracle fired partially or needs one more precondition; park with the exact missing piece.
* `candidate` — oracle fired with controls; goes to Phase 5 gates.
* `blocked` — could not be run (missing device, account, access); write what is needed.
* `excluded-class` — hit a class the program excludes; stop, spend no more requests.

**Ledger hygiene**

* Record the **app version and engine string on every row**; "clean on version N" is meaningless without N.
* Keep one ledger per target and one **regression subset** (the 20–40 cases that found something or came close) that runs first on every release.
* Link each `candidate` to its evidence folder; keep tokens and personal data redacted.
* Each release: diff schemes, parameters, association files, extensions, config bodies and flags first — new items become new rows.

## Evidence folder layout

```
<target>/evidence/<case-id>-<slug>/
  poc/            hosted pages, attacker app source (placeholders only in anything you share)
  logs/           listener excerpts with timestamps (redacted)
  media/          screenshots, short video with the real gesture sequence
  versions.txt    app build, engine string, OS, device model, settings state
  differential.md results on upstream browser and reference shell, with versions
  notes.md        what was tried, what failed, what the next sibling is
```

## Pre-report checklist (one line per gate)

* [ ] In scope (asset, build, class not excluded)
* [ ] Oracle captured by something other than my eyes
* [ ] Differential done (upstream, reference shell)
* [ ] Stock-device repro, default settings
* [ ] Gesture budget stated truthfully
* [ ] Attacker gains something the precondition did not already grant
* [ ] Dedupe (changelog, public advisories, known-issues) checked
* [ ] Impact demonstrated on my own accounts and marker data
* [ ] Controls recorded
* [ ] Redactions done, test accounts/artefacts cleaned up
