---
description: >-
  What to run first for each kind of target: full browser, super-app, mini-app
  container, wallet browser, AI browser, messenger; plus Android and desktop
  notes and time boxes.
---

# Target-Profile Playbooks

Which modules to run first, in which order, and what to skip — by **kind of target**. Pick the profile (or two, for hybrids), run the **first hour** list, then follow the order. The modules are on the sibling pages: SPF, EXT, NAV, BRG, ISO, FTR, DLF, CRD, TRU, AUTH, LOC, CFG, AIA.

{% hint style="info" %}
**How to use this page.** (1) Decide the profile from the app's behaviour, not its marketing — a "search app" that embeds a browser and a login broker is a super-app. (2) Fill the Rules Card (Phase 0) for the programs that apply. (3) Run the "first hour" list to get one signal per surface. (4) Spend the rest of the session where the first hour fired.
{% endhint %}

| Profile                                    | Run first                            | Then          | Usually skip                          |
| ------------------------------------------ | ------------------------------------ | ------------- | ------------------------------------- |
| Full browser (mobile or desktop)           | EXT, SPF, NAV, FTR, CRD              | ISO, TRU, DLF | CFG, AIA (unless an assistant exists) |
| Super-app / search app with in-app browser | BRG, EXT, AUTH, CFG, ISO             | NAV, FTR, LOC | SPF unless the header shows a title   |
| Mini-app container                         | BRG, CFG, AUTH, ISO                  | EXT, NAV      | CRD, SPF                              |
| Wallet or dApp browser                     | BRG, SPF (signing prompts), EXT, TRU | AUTH, ISO     | FTR                                   |
| AI browser or sidebar                      | AIA, BRG, ISO, NAV                   | EXT, FTR, CFG | DLF                                   |
| Messenger with in-app browser              | BRG, EXT, NAV, ISO                   | AUTH, LOC     | CRD                                   |
| Embedded WebView in a non-browser app      | EXT, BRG, ISO-07, TRU-07, AUTH-06    | LOC, DLF      | SPF, FTR                              |

## Profile A — Full browser (mobile or desktop)

**Why:** the browser _is_ the product; the programs pay for breaking browser guarantees without user help.

**First hour**

1. Phase 1 diffs: `window` diff and listener-header diff against the upstream browser (injected globals and extra headers show the vendor layer).
2. EXT-01 table, then EXT-02/03 for every scheme and parameter (one script, one matrix).
3. SPF-01/02/03/04 battery against the target and the upstream browser at the same engine milestone.
4. NAV-01/04/05 smoke (external-app prompts, own-scheme invocation, internal pages from frames).
5. FTR-05 (title/filename injection into internal list pages) with the universal beacon payload.

**Then:** CRD-02/05 (fill origin rules, sync binding), ISO-01/05, TRU-01/06, DLF-01/04.

**Order of expected value:** UXSS paths (EXT/NAV → ISO-01) > sync/password (CRD) > internal-page script (FTR) > spoofs (SPF, mostly low tier) > the rest.

**Pitfalls:** reporting an engine bug to the vendor (check the differential first); G1+ spoofs against programs that exclude interaction; reporting IDN homographs.

## Profile B — Super-app or search app with an in-app browser

**Why:** the in-app view shares login, tokens and a bridge with first-party pages; the program is usually the _app_ program, which pays for attacker input changing app behaviour and for token/session theft.

**First hour**

1. BRG-01/02: enumerate injected objects per origin/frame; denial baseline from an untrusted top frame **with** a positive control (a trusted-origin call or the vendor's own page).
2. EXT-01/12: scheme map and debug/override URLs; grep strings for `cheat`, `debug`, `host`, `override`.
3. AUTH-01: client table (client ids, redirects, scopes, first-party flag); AUTH-02 on each first-party client.
4. CFG-01 config capture on a fresh install.
5. ISO-08/LOC-09: listener diff for credentials/identifiers on third-party hosts.

**Then:** BRG-03…BRG-13 (frame, origin, allowlist, laundering), CFG-02/04/05, NAV-04, ISO-01.

**Order of expected value:** token → web-session chains (AUTH-02/05) > backend/host override (CFG-05) > bridge reach from an untrusted origin (BRG) > deeplink loads arbitrary URL in a trusted view (EXT-02) > content→action (CFG-02).

**Pitfalls:** "the allowlist exists, so it's safe" — test parsing (BRG-05) and _what is hosted_ on each allowed origin (BRG-11); counting a scheme-based redirect as a bug when it is the standard native-app pattern (the finding is the first-party client + unowned redirect, not "custom schemes").

## Profile C — Mini-app container

**Why:** third-party code runs inside the vendor's shell with bridge APIs; the trust boundary is the manifest and the allowlist.

**First hour:** CFG-09 (manifest rules, registration, launch paths), BRG-01/12 (method table from a legitimately trusted mini-app origin), BRG-11 (user-content/hosting origins in the allowlist), AUTH-11 (bridge-minted tokens), ISO-03 (storage sharing between mini-apps and tabs).

**Pitfalls:** the mini-app developer model may _intend_ broad capability — compare to what an **ordinary web page** or an **unapproved link-launched manifest** gets.

## Profile D — Wallet or dApp browser

**Why:** the prompts that matter are _signing and permission_ prompts; spoofing them moves funds.

**First hour:** SPF-11/13 (are signing prompts attributed to the right origin and the right transaction?), BRG-02/05 (provider object injected into every frame? origin allowlist for `eth_*`-style methods?), EXT-02/09 (deeplinks that pre-fill transactions), TRU-06 (permission attribution), AUTH-06 (session handoff).

**Pitfalls:** testnet-only proofs, **never** a real signature on mainnet; show a prompt naming the wrong origin or transaction, not just that a prompt exists.

## Profile E — AI browser or sidebar

**First hour:** AIA-01 capability table, AIA-03 rendering test (no model trick needed), AIA-02 with a planted marker in a second tab, AIA-04 on your own account, AIA-07 deeplink prompts. Then BRG (assistant view as privileged origin), ISO-05, NAV-06.

**Pitfalls:** stopping at "the model followed my instruction" — require a request at the listener or a state change; ignoring non-determinism — run each case 3 times and record the rate.

## Profile F — Messenger or app embedding a WebView

**First hour:** EXT-01/02/05/06 (links from messages, push payloads), BRG-01/04 (bridge injected into **all frames**? `isMainFrame` check?), NAV-04 (web content invoking app schemes), ISO-07 (WebView flags), LOC-06 (tokens in analytics/crash/URLs).

**Pitfalls:** attacker model `C` (a _message you send_) is the strongest here — craft the PoC as a message the victim receives, not as a local launch.

## Android notes (any profile)

* **Delivery:** `adb shell am start -a android.intent.action.VIEW -d "'<url>'" <package>`; nested quotes for `&`, `;`, `#`.
* **Intents:** `intent://…#Intent;scheme=…;package=…;S.browser_fallback_url=…;end` from a web page (NAV-03) and exported components from a test app (EXT-11, LOC-03).
* **WebView:** `setJavaScriptEnabled`, `addJavascriptInterface`, `allowFileAccess*`, `setMixedContentMode`, `setWebContentsDebuggingEnabled`; list devtools sockets (`/proc/net/unix`).
* **Network:** `network_security_config.xml`, user-CA trust, `cleartextTrafficPermitted`; a custom `TrustManager`/`HostnameVerifier` (TRU-02).
* **Storage:** `allowBackup`, `dataExtractionRules`, world-readable files, providers (`FileProvider` `<paths>`).
* **Signing/attestation:** if the server demands attestation, state that your PoC ran on a stock, attested device.

## Desktop notes (any profile)

* **Delivery:** `open -a '<Browser>' '<url>'` (macOS), `start`/`ShellExecute` (Windows), `xdg-open` (Linux).
* **Extra surfaces:** native messaging hosts and manifests (`allowed_origins`), loopback listeners, `--remote-debugging-port`, protocol-handler registration (NAV-12), private extension APIs granted to vendor domains (BRG-14), internal pages with message handlers, installer/updater paths, profile permissions.
* **File marking:** Mark-of-the-Web / quarantine attribute behaviour (DLF-10).
* **Differential:** the upstream browser at the _same milestone_ is always available — run it.

## Time boxes

| Block                          | Length      | Exit criterion                                                 |
| ------------------------------ | ----------- | -------------------------------------------------------------- |
| Recon + diffs (Phases 0–1)     | 60–90 min   | Seven inventory tables exist                                   |
| Lab/harness (Phase 2)          | 60 min      | One command launches any case; listener logs it                |
| First-hour battery per profile | 60 min      | One signal (or "clean") per module in the profile's first list |
| Deep dive on the best signal   | 2–3 h       | Finding-candidate or parked with reason                        |
| Sibling sweep after a hit      | 20 min      | Siblings tested or consciously skipped                         |
| Chain attempts                 | 20 min each | Impact proven or stopped at minimum proof                      |

## Hit-rate reality check

Most cases will be `clean`. Record them anyway (ledger): _what was tested clean_ is what stops you repeating work and is what lets a later release regression-run in minutes. A session that ends with a ledger of 60 clean cells and one parked lead is a **good** session.
