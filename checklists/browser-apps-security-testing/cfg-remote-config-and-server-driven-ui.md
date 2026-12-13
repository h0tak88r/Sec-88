---
description: >-
  9 test cards for remote config as an input channel: server-driven UI actions,
  route tables, flag overrides, host overrides, mini-app manifests.
---

# CFG · Remote Config, Server-Driven UI and Feature Flags

Super-apps and browsers are steered by configuration downloaded at runtime: feature flags, route tables, server-driven UI cards and action URIs, mini-app manifests, allowlists and blocklists. Configuration is an **input channel**: if an attacker can change what is delivered, or override it locally, they control behaviour without touching the binary.

**Root cause pattern:** config and server-driven UI are treated as trusted _code_, but (a) they travel without integrity protection, (b) an attacker-influenced string ends up inside a card/action, or (c) a local override (URL, file, pasteboard, local storage) is honoured in release builds.

**Attacker models:** `N` hostile network · `L` link · `A` co-installed app · `C` content author (feed or card content). **Typical programs that pay:** app/mobile programs ("deeplink changes behaviour", "backend override"); sometimes core web programs when per-user config objects lack authorization.

{% hint style="info" %}
**Start here.** CFG-01 (map who can write what), CFG-02 (action URIs inside server-driven cards — the bridge from _content_ to _navigation_), CFG-05 (backend/host override with session headers). **Do not report "flag present" or "config endpoint is HTTP" alone** — show an attacker-controlled change with an effect.
{% endhint %}

| ID     | Case                                                                                       | Attacker         | Gesture | Oracle        | Typical program fit |
| ------ | ------------------------------------------------------------------------------------------ | ---------------- | ------- | ------------- | ------------------- |
| CFG-01 | Map config sources: endpoints, integrity protection, cache location, who can write         | —                | —       | recon         | recon               |
| CFG-02 | Server-driven UI action URIs reachable from attacker-influenced content                    | C, W             | G1      | native result | app                 |
| CFG-03 | Remote-defined route tables; a deeplink supplying its own action list                      | L                | G0–G1   | native result | app                 |
| CFG-04 | Flag overrides by URL, file import, pasteboard or local storage; flags that disable checks | L, A             | G0      | native result | app                 |
| CFG-05 | Backend or host override; traffic redirection carrying session headers                     | L, A             | G0      | header log    | app (high)          |
| CFG-06 | Authorization on per-user config objects (another user's object applied to the victim)     | A (own accounts) | G0      | native result | app / web           |
| CFG-07 | Experiment, "labs" and internal pages exposed in release builds                            | L                | G0      | native result | app                 |
| CFG-08 | Integrity of security-relevant lists (allowlists, blocklists) on a hostile network         | N                | G0      | header log    | app                 |
| CFG-09 | Mini-app manifests: attacker-authored manifest declaring trusted domains or permissions    | C                | G1      | native result | app                 |

<details>

<summary><strong>CFG-01 — Map config sources: endpoints, integrity protection, cache location, who can write</strong></summary>

**Why it works (as a method):** every other CFG case starts from a precise list of _what the app reads at startup and runtime_ and _who can influence it_.

**Attacker / gesture:** — · **Class:** recon

**Steps**

1. Cold-start the app on a fresh install with a capture running (own network); list every request in the first minute: config, flags, experiments, mini-app catalogue, allowlists, push registration.
2. For each: transport (HTTPS with pinning/none), authentication, signature or hash on the body (look for `signature`, `etag`, `hash`, `jws` fields), caching (where on disk: shared container? world-readable?), TTL and fallback when the fetch fails.
3. Read the config bodies: keys that look like URLs, schemes, domain lists, `enabled`/`override`/`debug`, action/route definitions, script snippets.
4. Table: `source | transport | integrity | cache path | consumers | attacker-influenced fields?`.

**Oracle:** the table.

**Kill rules:** none; never report an inventory by itself.

**Chains to:** CFG-02…CFG-09 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>CFG-02 — Server-driven UI action URIs reachable from attacker-influenced content</strong></summary>

**Why it works:** server-driven cards carry an `action`/`deeplink`/`url` per button. If any text or URL inside a card originates from content an attacker can influence (feed item, search result title, shared card, user profile field, ad), the attacker's string becomes a _trusted action_, executed with the app's authority.

**Attacker / gesture:** `C`, `W` · `G1` · **Class:** CWE-74 / CWE-441

**Steps**

1. From CFG-01: list card/action schemas (`type`, `action`, `uri`, `payload`) and the **fields rendered from external content**.
2. Create content you control that feeds those fields (own feed entry, own page title/OG tags, own profile, a result for your own site) containing: internal schemes, the app's own deeplinks (EXT-12 style), `javascript:`, other apps' schemes.
3. View and tap the card; observe whether the action runs with the app's privileges.

**Payload skeleton**

```json
{"type":"button","title":"Open","action":{"uri":"<scheme>://<privileged-action>?<param>=<attacker-value>"}}
```

```html
<meta property="og:url" content="<scheme>://<action>?url=javascript:…">
```

**Oracle:** native result — a privileged action performed from content you authored; execution-context beacon if it lands in a trusted view.

**Controls:** a normal card action behaves as designed; fields escaped.

**Kill rules:** actions allow only an https allowlist; content cannot reach action fields; only the vendor's own editors can author cards.

**Impact:** content → privileged action (EXT-level impact with a _remote, no-install_ trigger).

**Chains to:** EXT-12, NAV-06, AIA-10 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>CFG-03 — Remote-defined route tables; a deeplink supplying its own action list</strong></summary>

**Why it works:** deeplink routing tables (`path → handler`) defined remotely, or deeplinks that carry **their own** action list/JSON (`<scheme>://run?actions=<base64>`), let a link choose handlers that are not meant to be externally reachable.

**Attacker / gesture:** `L` · `G0–G1` · **Class:** CWE-20 / CWE-862

**Steps**

1. Find route definitions in config (CFG-01) and handlers registered but not linked from the UI.
2. Craft deeplinks that supply: another route name; a JSON/base64 blob describing actions; nested deeplinks inside parameters (EXT-04).
3. Compare reachability from outside (EXT delivery) vs inside (UI).

**Payload skeleton**

```
<scheme>://route?name=<internal-route>&args=<json-or-base64>
<scheme>://run?actions=<base64({"type":"openUrl","url":"https://<attacker-host>/"})>
```

**Oracle:** native result — internal route executed from an external link.

**Controls:** documented routes behave as designed.

**Kill rules:** the internal route is inert/needs auth; payload is validated against a schema and allowlist.

**Chains to:** EXT-03, EXT-12 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>CFG-04 — Flag overrides by URL, file import, pasteboard or local storage; flags that disable checks</strong></summary>

**Why it works:** developers ship override mechanisms for QA ("cheat" links, import-config files, pasteboard watchers, a debug panel reading `UserDefaults`/`SharedPreferences`). If those remain active in release builds and any _external actor_ can reach them, a flag such as `skip_origin_check`, `allow_all_hosts` or `enable_debug_bridge` can be flipped.

**Attacker / gesture:** `L`, `A` · `G0` · **Class:** CWE-489 / CWE-912

**Steps**

1. From strings/class names (EXT-12) and CFG-01: list flag names that look security-relevant (`*check*`, `*allow*`, `*skip*`, `*debug*`, `*insecure*`, `*override*`).
2. Find the setter paths: deeplink grammar, import of a config blob (clipboard or file), reading from a shared container/pasteboard, `UserDefaults` keys writable by **another app** via URL scheme parameters.
3. Set a flag with a **visible, harmless effect** first; then test whether security-relevant ones take effect without a debug build.

**Payload skeleton**

```
<scheme>://<cheat-host>/<path>?<flag>=<value>
<scheme>://<cheat-host>/import?config=<base64-config-blob>
```

**Oracle:** native result — a flag changed and observably effective (UI/behaviour/traffic differs; for check-disabling flags, the protected outcome occurs).

**Controls:** the same link/flag without the override does nothing.

**Kill rules:** handler is a no-op in release; requires a developer account or internal build; changes only cosmetic flags.

**Impact:** disabling a security check through a link → high; cosmetic flags → informational.

**Chains to:** EXT-12, BRG-12, CFG-05 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>CFG-05 — Backend or host override; traffic redirection carrying session headers</strong></summary>

**Why it works:** the API base URL / environment (staging, "custom backend", proxy) is configurable at runtime for QA. When an external link, imported config or local storage can set it, all subsequent API traffic — including auth headers — goes to the attacker's host.

**Attacker / gesture:** `L`, `A`, `N` · `G0` · **Class:** CWE-918 (client-side) / CWE-346 / CWE-522

**Steps**

1. Locate settings such as `api_host`, `base_url`, `environment`, `backend_override`, `custom_server`, `host_mapping`, `socks_proxy` (strings/config/debug UI).
2. Find any external setter (CFG-04 paths); set it to `<attacker-host>` with your listener running (on your **own** account/device).
3. Use the app normally; log headers, bodies, cookies and tokens received; check which hosts continue to receive traffic.

**Oracle:** header log — session/auth headers or API bodies of your own account arrive at `<attacker-host>`.

**Controls:** without the override, the listener sees nothing; with a host that fails TLS validation the connection is refused.

**Kill rules:** override requires the in-app debug screen unlocked by a secret/internal flag; HTTPS + pinning rejects your host and no downgrade path exists.

**Impact:** full session capture through one link → top of the app-program table.

**Chains to:** EXT-12, TRU-05, AUTH-06 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>CFG-06 — Authorization on per-user config objects (another user's object applied to the victim)</strong></summary>

**Why it works:** per-user server objects (profiles, saved cards/layouts, shortcuts, "shared configs") are fetched by an id the client supplies; a missing owner check applies **another user's** object, or lets one user write an object that the victim later loads (stored action URIs → CFG-02).

**Attacker / gesture:** `A` (two own accounts) · `G0` · **Class:** CWE-639 / CWE-285

**Steps**

1. Identify endpoints that read/write user config: `GET /config/<id>`, `PUT /layout`, share-config links.
2. With **account A and account B (both yours)**: A creates an object containing a marker action URI; B requests it by id / applies a shared link; compare.
3. Cap request volume; never enumerate ids you do not own.

**Oracle:** native result — account B's client renders/executes content authored by A without B's consent; or B reads A's private object.

**Controls:** B requesting B's own object works; random ids denied.

**Kill rules:** objects are public by design (shared with explicit consent); content is escaped and actions restricted.

**Chains to:** CFG-02, AIA-10 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>CFG-07 — Experiment, "labs" and internal pages exposed in release builds</strong></summary>

**Why it works:** unreleased features and internal tooling (log viewers, URL tester, feature toggles, crash triggers) ship in the binary and are reachable by URL or by flag; they bypass the checks of the production path (extra bridges, relaxed origin policy, debug views).

**Attacker / gesture:** `L` · `G0` · **Class:** CWE-489

**Steps**

1. List internal page names/schemes (`<internal>://flags`, `…/labs`, `…/debug`, hidden settings, `about:`-style pages) from strings and config.
2. Reach them via EXT/NAV paths from outside; check what each exposes (read-only values vs setters, extra bridges, file/URL loaders).
3. Compare their security properties (BRG-14) with production views.

**Oracle:** native result — an internal page reachable and operating from an external link.

**Controls:** the production path for the same function.

**Kill rules:** page loads but shows only version/info; reachable only from the same signed-in vendor staff account.

**Chains to:** NAV-05, BRG-14 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>CFG-08 — Integrity of security-relevant lists (allowlists, blocklists) on a hostile network</strong></summary>

**Why it works:** the bridge origin allowlist, safe-browsing list, pinning list or "trusted hosts" are fetched at runtime. If the fetch can be intercepted (cleartext, trust-all TLS, no signature) or poisoned (cache file in a shared container), the attacker edits the list.

**Attacker / gesture:** `N` · `G0` · **Class:** CWE-345 / CWE-494

**Steps**

1. From CFG-01: which lists are fetched, from where, with what integrity? (HTTPS+valid cert = fine unless pinned-trust is broken: TRU-02; look for HTTP, missing signature verification, cache that is re-read without checking.)
2. On your own network with your own device, modify the list in transit (proxy) — add `<attacker-host>` to the allowlist; observe the effect (BRG-02 harness).
3. Static check for signature verification code paths; test a corrupted/missing signature.

**Oracle:** header log / native result — a bridge/permission previously denied to `<attacker-host>` is now granted after list modification.

**Controls:** unmodified list: denied; modified with an invalid signature: rejected.

**Kill rules:** TLS validated, list signed and verified; needs a CA installed on the device.

**Chains to:** TRU-02, BRG-05 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>CFG-09 — Mini-app manifests: attacker-authored manifest declaring trusted domains or permissions</strong></summary>

**Why it works:** mini-app platforms let third parties publish apps with a manifest listing allowed domains, requested permissions and entry URLs. If registration is open and the host app maps manifest domains to bridge trust, a malicious mini-app (or a hosted manifest referenced by link) gains bridge privileges for domains it controls.

**Attacker / gesture:** `C` (mini-app developer) · `G1` · **Class:** CWE-285 / CWE-863

**Steps**

1. Read the platform docs: manifest fields, review process, how a mini-app is launched (link, QR, search).
2. Register a developer account **only if the program allows it**; publish a test mini-app declaring `<attacker-host>` as trusted and request the strongest permissions; or test link-launching of an unreviewed/hosted manifest.
3. From the mini-app, call the bridge methods available to mini-apps (BRG-01/12) and compare with what an ordinary web page gets.

**Oracle:** native result — privileged methods succeed from your mini-app origin that fail from an ordinary page.

**Controls:** an unregistered origin is denied.

**Kill rules:** registration is vetted, scoped and part of the legitimate developer model with no way for an attacker to launch an unreviewed manifest on a victim device.

**Chains to:** BRG-12, AUTH-11 · **Prior art:** no public reference collected.

</details>

## Sweeps and chains

* **Sibling sweep:** every config source × every field that reaches a _sink_ (URL load, action, host, flag) — trace field-to-sink, not field-to-screen.
* **Chains:** CFG-02/06 → EXT (content → action) · CFG-04 → CFG-05 → AUTH-06 (override → backend → session) · CFG-08 → BRG-05 (allowlist poisoning → bridge reach).
* **Regression lane:** snapshot all config bodies per release; diff new flag names, new action types, new domains in allowlists.

## Kill rules for this module

* [ ] Observation without effect ("flag exists", "config over HTTP") → not a finding.
* [ ] Override needs an internal build, developer account, or physical access → kill.
* [ ] Attacker cannot influence the field that reaches the sink → no gain.
* [ ] Integrity is protected (TLS + signature) and verification is exercised → record clean.
* [ ] Another user's config applied only with that user's explicit consent → by design.

## References

No public reference collected for this module's cases; use the vendor's own developer documentation and the OWASP MASTG network and local-storage tests as context.
