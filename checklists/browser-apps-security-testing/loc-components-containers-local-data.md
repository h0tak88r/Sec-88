---
description: >-
  10 test cards for extensions, shared containers, exported components,
  private-mode residue, tokens in logs and identifiers sent to third parties.
---

# LOC · Components, Containers and Local Data

A modern app is a _package_: the main binary, extensions (share, widgets, keyboard, notification, intents), shared containers, keychain groups, exported components. This module tests **what each component can read, what leaves the device, and what private mode really promises**.

**Root cause pattern:** secrets sit where a weaker component can read them; private-mode guarantees are applied to the tab store but not to side stores (suggestions, snapshots, search index, keyboard cache, sync); identifiers or tokens leave the app through logs, analytics, backups or custom headers.

**Attacker models:** `A` co-installed app · `P` physical/local user · `N` network. **Typical programs that pay:** app/mobile programs (sensitive data in shared storage, token leakage) and browser programs (private-mode isolation). **Many programs exclude `P`-only findings, jailbreak-dependent items and "missing" protections without a concrete leak** — design every case around a _non-privileged reader_ and a _specific secret_.

{% hint style="info" %}
**Start here.** LOC-01 (inventory), then LOC-02 (what the **extensions** can read of the main app's secrets — extensions are weaker and numerous), LOC-06 (tokens in logs/analytics/backups — observable from your own network capture), LOC-09 (identifier/header egress to third parties).
{% endhint %}

| ID     | Case                                                                                                         | Attacker | Gesture | Oracle        | Typical program fit        |
| ------ | ------------------------------------------------------------------------------------------------------------ | -------- | ------- | ------------- | -------------------------- |
| LOC-01 | Component inventory: entitlements, shared containers, keychain groups, exported components                   | —        | —       | recon         | recon                      |
| LOC-02 | Shared-container contents readable by weaker components                                                      | A        | G0      | native result | app                        |
| LOC-03 | Android exported providers, services and receivers; permission protection levels                             | A        | G0      | native result | app                        |
| LOC-04 | Keyboard, share, notification and widget extensions: data egress and URL handling                            | A, N     | G0–G1   | header log    | app                        |
| LOC-05 | Private-mode residue: history, snapshots, suggestions, system search index, keyboard cache, thumbnails, sync | P        | G0      | native result | browser (policy-dependent) |
| LOC-06 | Tokens and auth URLs in logs, analytics, crash reports and backups                                           | N, P     | G0      | header log    | app                        |
| LOC-07 | App-switcher snapshot and screen-capture protection for sensitive pages                                      | P        | G0      | screenshot    | app (often excluded)       |
| LOC-08 | Desktop: native messaging hosts, local listeners, profile permissions, remote-debugging port                 | A, W     | G0      | native result | browser (desktop)          |
| LOC-09 | Stable identifiers or custom headers sent to third-party sites                                               | W, N     | G0      | header log    | app                        |
| LOC-10 | Handoff, continuity and cloud sync of private or internal URLs                                               | P, N     | G0      | header log    | browser / app              |

<details>

<summary><strong>LOC-01 — Component inventory: entitlements, shared containers, keychain groups, exported components</strong></summary>

**Why it works (as a method):** each extra component is another binary, another parser of untrusted input, and another reader of shared secrets.

**Attacker / gesture:** — · **Class:** recon

**Steps**

1. **iOS:** `ls <App>.app/PlugIns` (extensions); for each `codesign -d --entitlements :- <appex>` → app groups, keychain groups, associated domains, background modes; `plutil -p Info.plist` → `NSExtension` activation rules, `CFBundleURLTypes`, `UIBackgroundModes`, `NSAppTransportSecurity`.
2. **Android:** `aapt2 dump xmltree --file AndroidManifest.xml` → exported activities/services/receivers/providers, `permission` protection levels, `<queries>`, `taskAffinity`, backup flags (`allowBackup`, `dataExtractionRules`).
3. **Desktop:** native messaging manifests, installed helpers/services, listening ports, profile directory permissions.
4. Table: `component | process | entitlement/permission | reads (containers, keychain) | untrusted inputs | exported?`.

**Oracle:** the table.

**Kill rules:** none; never report an inventory by itself.

**Chains to:** LOC-02…LOC-04, EXT-08, DLF-07 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>LOC-02 — Shared-container contents readable by weaker components</strong></summary>

**Why it works:** an app group/shared container lets every extension read files the main app wrote; extensions (share, keyboard, widgets) process more untrusted input and run with weaker review, so any secret in the container is exposed to the weakest code path. On Android, shared UIDs or world-readable files do the same across apps.

**Attacker / gesture:** `A` · `G0` · **Class:** CWE-922 / CWE-732

**Steps**

1. Lab device: list the app-group container (`<group>/…`) and shared preferences/keychain items the extensions can read (their entitlement list from LOC-01).
2. Search for tokens, cookies, session databases, password caches, history, plain-text identifiers (`grep -a` for the markers you created with your own test account).
3. Decide who can read: only team-signed components of the same vendor (expected) vs a **different team's** app (never possible on stock iOS) — so the finding is about _extension → secret exposure through the extension's own input surfaces_ (e.g. a widget/share URL handler that reflects container data).

**Oracle:** native result — marker secret found in a location readable by a weaker component, plus a path by which attacker input makes that component reveal it.

**Controls:** keychain items marked `AfterFirstUnlockThisDeviceOnly` and not shared; container permissions.

**Kill rules:** requires jailbreak/root to read the container and no attacker-reachable disclosure path; same-team components reading same-team data by design.

**Impact:** session/token exposure through an extension input channel (mid–high only with the channel proven).

**Chains to:** LOC-04, AUTH-10, CRD-10 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>LOC-03 — Android exported providers, services and receivers; permission protection levels</strong></summary>

**Why it works:** components with `exported=true` (or an intent-filter without `exported=false` on older targets) accept calls from any app; `permission` attributes with `normal` protection level are granted to every app that asks.

**Attacker / gesture:** `A` · `G0` · **Class:** CWE-926 / CWE-927

**Steps**

1. From LOC-01: for each exported component: `adb shell am start/startservice/broadcast -n <pkg>/<component> --es <k> <v>`; providers via `content query/insert/update/delete`.
2. Look at the result: data returned, state changed, activity exposing a WebView with attacker URL (EXT-11), service performing privileged work (download, install, upload).
3. Test with a test app declaring/lacking the declared permission; check `protectionLevel` (`normal` vs `signature`).

**Oracle:** native result — data returned or state changed by a call from a non-privileged test app.

**Controls:** the same call from `adb shell` shell UID is expected to work; compare against a plain third-party app UID.

**Kill rules:** component only returns constant public data; `signature` permission applies; reachable only with `adb`.

**Chains to:** EXT-11, DLF-07 · **Prior art:** OWASP MASTG IPC tests.

</details>

<details>

<summary><strong>LOC-04 — Keyboard, share, notification and widget extensions: data egress and URL handling</strong></summary>

**Why it works:** extensions have their own network stacks, analytics and URL handlers. A keyboard with "full access" talks to servers; a share extension hands attacker-influenced URLs to the host app; a notification service extension rewrites payloads.

**Attacker / gesture:** `A`, `N` · `G0–G1` · **Class:** CWE-200 / CWE-20

**Steps**

1. For each extension: capture its network traffic on your own device (separate process; filter by process name or SNI) and see what it sends (typed text? URLs? identifiers? tokens?).
2. Check handling of attacker-chosen inputs (shared URL/text/file, notification payload keys): same payload sets as EXT-02/06/08.
3. Check what the extension writes to the shared container and whether the host app trusts it (LOC-02, EXT-08).

**Oracle:** header log — sensitive user data in extension traffic, or attacker URL reaching a trusted view through the extension.

**Controls:** extension with "full access" off sends nothing; a benign input behaves normally.

**Kill rules:** documented telemetry with no secret; needs the user to enable full access _and_ the traffic is to the vendor only.

**Chains to:** EXT-05, EXT-06, EXT-08 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>LOC-05 — Private-mode residue: history, snapshots, suggestions, system search index, keyboard cache, thumbnails, sync</strong></summary>

**Why it works:** private mode clears or avoids the main history store, but side stores are written by other subsystems: the tab-switcher snapshot, the OS search index (Spotlight/App Search), suggestion providers, the keyboard's learned words, thumbnail cache, crash reports, sync queues.

**Attacker / gesture:** `P` · `G0` · **Class:** CWE-359 / CWE-212

**Steps**

1. Browse to `https://<attacker-host>/<unique-marker>` in a private tab, type a unique search string, then close all private tabs.
2. Look for the marker in: tab switcher snapshots, OS search results, suggestions, history/recent-tabs lists on **another signed-in device**, `grep -a` over the app's sandbox (lab device), network capture to sync/telemetry hosts (LOC-06).
3. Repeat after switching accounts/profiles.

**Oracle:** native result / header log — the marker appears outside the private session lifecycle.

**Controls:** the same marker in a normal tab (expected to be stored).

**Kill rules:** requires physical access to an unlocked device (many programs exclude); OS-level feature outside the app's control (system keyboard learning).

**Impact:** privacy guarantee broken — mid at best; strongest when the residue **syncs to another device or a server**.

**Chains to:** ISO-04, LOC-10 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>LOC-06 — Tokens and auth URLs in logs, analytics, crash reports and backups</strong></summary>

**Why it works:** URL-carrying events (screen-view analytics, error reports, "recent links", deep-link logging) record full URLs including tokens, codes and tickets; backups include databases with session material.

**Attacker / gesture:** `N`, `P` · `G0` · **Class:** CWE-532 / CWE-312

**Steps**

1. Perform a login or token flow on your own test account while capturing **all** outgoing traffic (own network) and the device log (lab device).
2. Search captures/logs for the token, code, ticket and cookie values from that flow; list the hosts (analytics, crash, ad, push).
3. Check iOS backup / Android `allowBackup` content for databases with tokens (own device).
4. Check whether the leaked value is **still valid** and what it grants (use only on your own account).

**Payload skeleton (search)**

```bash
rg -a -n "<token-fragment>|<code>|<ticket>" capture.har device.log backup_dump/
```

**Oracle:** header log — a live auth artefact arrives at an analytics/third-party host; or readable in a backup.

**Controls:** a no-auth browsing session produces none of these.

**Kill rules:** artefact is already expired or single-use-consumed; only device-local log (needs `P`/ADB); token sent only to the vendor's own authenticated endpoint.

**Impact:** third-party disclosure of live tokens → high only if the token is valid and exercised on your own account.

**Chains to:** AUTH-07 · **Prior art:** OWASP MASTG logging/backup tests.

</details>

<details>

<summary><strong>LOC-07 — App-switcher snapshot and screen-capture protection for sensitive pages</strong></summary>

**Why it works:** sensitive pages (password manager, wallet, token screens) remain visible in OS snapshots or screen recordings when no blur/secure flag is applied.

**Attacker / gesture:** `P` · `G0` · **Class:** CWE-200

**Steps**

1. Open the sensitive screen, press home, open the app switcher, screenshot; Android: check `FLAG_SECURE`.
2. Record: what is visible, what is blurred.

**Oracle:** screenshot of snapshot containing a marker secret.

**Kill rules:** **most programs exclude physical-access and snapshot findings**; only report when the program explicitly lists it.

**Prior art:** no public reference collected.

</details>

<details>

<summary><strong>LOC-08 — Desktop: native messaging hosts, local listeners, profile permissions, remote-debugging port</strong></summary>

**Why it works:** desktop browsers register helper hosts (native messaging), listen on loopback for companion apps/sync/debug, and store profiles in user-readable folders; any local web page or app can talk to a loopback service that trusts "localhost".

**Attacker / gesture:** `A`, `W` · `G0` · **Class:** CWE-306 / CWE-1327

**Steps**

1. List listening ports of browser processes (`lsof -nP -iTCP -sTCP:LISTEN -a -p <pid>`), native messaging manifests (`allowed_origins`/`allowed_extensions`), command-line flags (`--remote-debugging-port`).
2. From a **web page**: `fetch('http://127.0.0.1:<port>/…')`, WebSocket upgrade; from a **local non-privileged process**: connect and send commands (NAV-11).
3. Check profile and cookie database permissions.

**Oracle:** native result — data or action obtained from a local listener by a non-privileged caller (own profile).

**Controls:** upstream browser exposes none.

**Kill rules:** requires local code execution at the same privilege (excluded); debug port only with a flag the user sets.

**Chains to:** NAV-11, NAV-12 · **Prior art:** CVE-2018-1000006 (Electron protocol handler argument injection — class lesson for desktop registration).

</details>

<details>

<summary><strong>LOC-09 — Stable identifiers or custom headers sent to third-party sites</strong></summary>

**Why it works:** the app adds device ids, user ids or auth headers to _all_ WebView requests (interceptors), or leaks them via `Referer`/custom user-agent fields, letting any site track the user or capture a credential (ISO-08 is the credential case; this is the identifier/privacy case).

**Attacker / gesture:** `W`, `N` · `G0` · **Class:** CWE-359 / CWE-201

**Steps**

1. Listener diff: load `https://<attacker-host>/h` in the target and in the upstream browser; compare all request headers, the user-agent string and `Sec-CH-*` fields.
2. Classify each extra header: random per-install id, account id, device model, hashed email, auth token.
3. Test whether the identifier is stable across private mode, sessions and logout.

**Oracle:** header log — a stable cross-site identifier (or credential) at a third-party host.

**Controls:** the upstream browser sends none.

**Kill rules:** only ordinary client hints; per-request random value; header goes to first-party hosts only. Identifier-only leaks are privacy leads — report only if the program pays privacy and the id links to the account.

**Chains to:** ISO-08 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>LOC-10 — Handoff, continuity and cloud sync of private or internal URLs</strong></summary>

**Why it works:** OS handoff and sync features advertise the current URL/page to other devices and to servers; private tabs and internal pages (login with tokens in the URL) are included by mistake.

**Attacker / gesture:** `P`, `N` · `G0` · **Class:** CWE-200

**Steps**

1. With two own devices on the same account: open a private tab and an auth-URL page; check the second device's handoff list, "tabs from other devices", and the sync traffic (LOC-05).
2. Check whether `NSUserActivity` is marked `eligibleForHandoff = false` for private/internal pages.

**Oracle:** native result — private/internal URL visible on another device or in sync traffic.

**Kill rules:** URLs are scrubbed of tokens and private tabs excluded; programs treat as same-account display.

**Prior art:** no public reference collected.

</details>

## Sweeps and chains

* **Sibling sweep:** every component (main app, each extension, each Android component, each desktop helper) × every secret type (token, cookie, history, password, identifier).
* **Chains:** LOC-02 + EXT-08 (share extension reflects container data) · LOC-06 + AUTH-05 (leaked token → session) · LOC-09 + ISO-08 (identifier vs credential).
* **Regression lane:** diff entitlements, manifests and extension lists between releases; every new extension is new surface.

## Kill rules for this module

* [ ] Finding needs physical access, an unlocked device, a jailbreak/root or ADB → most programs exclude.
* [ ] Reader is a same-team component by design and there is no attacker-reachable disclosure path → no gap.
* [ ] "Missing" protection (snapshot blur, backup flag, pinning) without a leaked secret → informational.
* [ ] Leaked artefact is expired, single-use consumed or only to the vendor's own endpoint → no impact.
* [ ] Identifier is random per request or limited to documented client hints → kill.

## References

CVE-2018-1000006 · OWASP MASTG IPC, logging and backup tests.
