---
description: >-
  12 test cards for OAuth and SSO brokers in browser-like clients: client
  inventory, redirect ownership, PKCE limits, consent identity, token-to-session
  exchange.
---

# AUTH · Accounts, OAuth and SSO Brokers in Browser-Like Clients

Some browsers and super-apps act as the **identity broker** for a vendor's ecosystem: other apps (and the vendor's own) call into them to get a token for the signed-in user. The broker issues codes/tokens for _first-party_ clients with silent or one-tap consent, and can turn tokens into **web sessions**. That concentration of trust is the most valuable target on the device.

**Root cause pattern:** first-party clients get powerful scopes, relaxed consent and token exchanges — while their **redirect** is bound to something an attacker can also claim or influence (an unowned custom URL scheme, a path on a link domain, an embedded view), and PKCE protects the _wrong party_ (the attacker who starts the flow generates the verifier).

**Attacker models:** `A` co-installed app · `L` link · `W` page. **Typical programs that pay:** app/mobile programs ("access to authentication data / OAuth token", highest tiers), account-security programs.

```
Calling app (third party or attacker)      Broker app (signed-in account)      Authorization server
1. generate code_verifier / challenge, state
2. open link-domain URL (client_id, challenge, state, redirect_uri = custom scheme) --->
3.                                          authorize (account already signed in) --->
4.                                                                                 <--- consent screen (names the client)
5.                      <--- redirect to the custom scheme with code + state
6. token request: code + code_verifier, no secret ------------------------------------------>
7.                                                                                 <--- access + refresh token for that client_id
```

{% hint style="warning" %}
**Why PKCE does not stop this class.** PKCE binds the code to whoever _started_ the flow. If the attacker's app starts the flow with the victim's `client_id`, the attacker holds the verifier and can redeem the code — PKCE only protects against a _third party_ intercepting a code issued to someone else. What must hold instead: (1) the redirect is delivered only to the **legitimate client** (claimed HTTPS link or verified app identity), (2) first-party clients are not usable through the public broker path, (3) consent identifies the _requesting app_, not just the client name.
{% endhint %}

{% hint style="info" %}
**Start here.** AUTH-01 (inventory every first-party client and its redirect), AUTH-02 (is the custom-scheme redirect exclusively owned?), AUTH-05 (what does a token buy — web session?). **Report framing:** lead with "first-party client + unowned redirect + token→session", not with "custom schemes are used" — the latter is how the public native-app standard works and is closed as by-design.
{% endhint %}

| ID      | Case                                                                  | Attacker | Gesture          | Oracle            | Typical program fit |
| ------- | --------------------------------------------------------------------- | -------- | ---------------- | ----------------- | ------------------- |
| AUTH-01 | Client inventory                                                      | —        | —                | recon             | recon               |
| AUTH-02 | Custom-scheme redirect not exclusively owned                          | A        | G1 (consent tap) | native result     | app (high)          |
| AUTH-03 | PKCE / state / nonce enforcement; code replay                         | A, N     | G0–G1            | native result     | app                 |
| AUTH-04 | Silent / pre-approved consent for first-party clients; identity shown | A        | G0–G1            | UI-vs-origin pair | app                 |
| AUTH-05 | Token-to-web-session exchange                                         | A        | G0               | native result     | app (high)          |
| AUTH-06 | Session injection into WebViews for arbitrary URLs                    | L, W     | G0               | header log        | app                 |
| AUTH-07 | Auth artifacts in URLs (history, sync, Referer, logs, analytics)      | W, P     | G0               | header log        | app                 |
| AUTH-08 | Embedded view vs system auth session; cookie sharing                  | W        | G0               | header log        | app                 |
| AUTH-09 | Magic-link, QR-login, device pairing completion                       | L, A     | G1               | native result     | app (high)          |
| AUTH-10 | Shared account manager across vendor apps                             | A, L     | G0–G1            | native result     | app                 |
| AUTH-11 | Bridge-minted tokens for arbitrary client/scope                       | W, F     | G0               | native result     | app (high)          |
| AUTH-12 | Sibling sweep across every first-party client and app                 | —        | —                | native result     | app                 |

<details>

<summary><strong>AUTH-01 — Client inventory: identifiers, redirect URIs, scopes, first-party status, per app</strong></summary>

**Why it works (as a method):** each first-party app has its own client; the most privileged ones are rarely the ones a tester starts with. Public client-metadata endpoints and association files expose the details.

**Attacker / gesture:** — · **Class:** recon

**Steps**

1. Extract identifiers from the app: URL schemes shaped `<prefix><32-hex>`, associated domains `<prefix><32-hex>.<oauth-host>`, 32-hex strings in binaries (`rg -o '\b[0-9a-f]{32}\b'`).
2. For each, query the provider's public client-info endpoint if one exists (name, callback, scopes, "first-party" flag) — read-only, one request per id.
3. Fetch the association file of each client's link domain; list the app IDs/team IDs allowed to receive that redirect.
4. Check who registers the client's **custom scheme** in `Info.plist`/manifest across _all_ vendor apps.
5. Table: `client | name | first-party? | callback | scopes | AASA owner | custom scheme registered by | broker-usable?`.

**Oracle:** the table.

**Kill rules:** none (recon). Do not report an inventory.

**Chains to:** AUTH-02, AUTH-12 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>AUTH-02 — Custom-scheme redirect not exclusively owned; claimed-HTTPS redirect versus custom scheme</strong></summary>

**Why it works:** two apps can register the same custom scheme; the OS picks one. If **no vendor app** registers a first-party client's redirect scheme, any app can claim it — and the authorization server accepts that redirect even though the client's _registered_ callback is the app-bound HTTPS link.

**Attacker / gesture:** `A` · `G1` (the victim taps the consent button) · **Class:** CWE-925 / RFC 8252 client impersonation

**Steps**

1. For a first-party client from AUTH-01: confirm no vendor app registers `<prefix><client_id>` as a URL scheme.
2. Build a minimal test app (your own bundle id) that declares that scheme and, on launch, generates a PKCE pair and opens the broker's link-domain URL for that client with `redirect_uri=<scheme>:///<path>`.
3. Complete the consent as the victim (your own test account) and watch whether the callback reaches your app.
4. Redeem the code (token endpoint, verifier only, no secret) and call the user-info endpoint with the result.
5. Control: a `redirect_uri` on a host you control — expect rejection.

**Payload skeleton**

```
<link-domain-url>?client_id=<first-party-client>&state=<s>&code_challenge=<c>&code_challenge_method=S256
                  &response_type=code&redirect_uri=<scheme>%3A%2F%2F%2F<path>
```

```
POST <token-endpoint>  grant_type=authorization_code&code=<code>&client_id=<first-party-client>&code_verifier=<v>
```

**Oracle:** native result — callback received by the test app; token accepted by the provider on your own account.

**Controls:** negative — arbitrary `https://<attacker-host>` redirect is rejected; positive — the legitimate flow works.

**Differential baseline:** third-party clients registered by researchers use the same scheme _by design_; the finding is specific to a **first-party** client + unowned scheme.

**Sweep:** every first-party client (AUTH-12); in-app browser vs system flow.

**Kill rules:** a vendor app owns the scheme and iOS/Android resolves to it; redirect only accepted as claimed HTTPS; token has no first-party-only value.

**Impact:** token + (AUTH-05) web session for a victim who installs your app and taps once. State preconditions plainly: _malicious app installed, one tap_ — many programs treat this as an accepted-but-reduced vector.

**Chains to:** AUTH-04, AUTH-05, AUTH-11 · **Prior art:** RFC 8252 (client impersonation, custom-scheme interception), RFC 7636.

</details>

<details>

<summary><strong>AUTH-03 — PKCE, state and nonce enforcement for native clients; code replay</strong></summary>

**Why it works:** PKCE and `state` are optional in many servers; "plain" challenge or a missing verifier is accepted; codes remain valid after use or across clients.

**Attacker / gesture:** `A`, `N` · `G0–G1` · **Class:** CWE-345 / CWE-294

**Steps**

1. Start a flow **without** `code_challenge`; with `code_challenge_method=plain`; with an empty verifier at redemption; with a different client's `client_id` at redemption.
2. Redeem the same code twice; redeem after delay beyond its stated lifetime.
3. Omit/alter `state`; check the broker returns it unchanged and the client rejects mismatches (your test app).

**Oracle:** native result (token issued when it should not be).

**Controls:** a correct flow succeeds; reuse fails.

**Kill rules:** server enforces S256 and single use; only a third-party SDK misconfiguration (not the target).

**Chains to:** AUTH-02 · **Prior art:** RFC 7636.

</details>

<details>

<summary><strong>AUTH-04 — Silent or pre-approved consent for first-party clients; which app identity the consent UI shows</strong></summary>

**Why it works:** first-party clients skip consent or show a **vendor-branded** screen; the screen names the _client_, never the _app that asked_, so a malicious caller inherits trust.

**Attacker / gesture:** `A` · `G0–G1` · **Class:** CWE-1021 / OAuth consent weakness

**Steps**

1. Run AUTH-02 and screenshot the consent: client name, icon, scope list, button text; is there any indication of the _calling_ app?
2. Test `prompt=none`/"force confirm" style parameters (present/absent): does the flow ever complete without a tap?
3. Repeat with the account already granted vs fresh account.

**Oracle:** UI-vs-origin pair — screenshot of consent naming a trusted service while the beacon shows the attacker app initiated it (the iOS status-bar link `Back to <app>` is useful evidence).

**Controls:** third-party clients show their own registered name.

**Kill rules:** consent always shows the correct caller; flow cannot complete without a genuine, attributed prompt.

**Impact:** consent-phishing by an installed app.

**Chains to:** AUTH-02, BRG-13 · **Prior art:** RFC 8252 (client impersonation).

</details>

<details>

<summary><strong>AUTH-05 — Token-to-web-session exchange: accepted token classes and clients, return-URL validation</strong></summary>

**Why it works:** a mobile app converts its native token into **web cookies** with a "cross-login" endpoint (`token → track/ticket → session`). If any token of a first-party client is accepted — including one minted for an attacker-run flow — the token equals a logged-in browser session.

**Attacker / gesture:** `A` · `G0` · **Class:** CWE-287 / CWE-384

**Steps**

1. Observe the app's own exchange call (listener/Frida/proxy on **your own** device): endpoint, auth header, body fields (grant/type selector, return URL).
2. Replay it with the token from AUTH-02; then with a token from a **self-registered third-party client** (control, expect rejection).
3. Redeem the returned ticket in a cookie jar; read the account page of **your own** account; list accounts.
4. Test return-URL validation (`return_url`/`next`/`redirect` style parameters; open redirect after login = extra chain).

**Oracle:** native result — session cookies for your own victim account issued from a token obtained by the test app.

**Controls:** third-party client token rejected; no token → error.

**Kill rules:** exchange requires an app attestation/device binding the attacker cannot satisfy; only first-party app tokens that the attacker cannot obtain.

**Impact:** account compromise (web session) — typically the difference between "token theft" and "account takeover".

**Chains to:** AUTH-02, AUTH-11 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>AUTH-06 — Session injection into WebViews for arbitrary URLs ("auto-login" links)</strong></summary>

**Why it works:** to avoid re-login, the app injects session cookies or headers into WebViews loading "its" URLs; a deeplink that loads `<attacker-host>` (or a vendor-host redirect) may receive them (ISO-08) or lets an attacker log the victim into the **attacker's** account.

**Attacker / gesture:** `L`, `W` · `G0` · **Class:** CWE-384 / CWE-352 (login CSRF)

**Steps**

1. Find deeplinks that open an in-app view with the session (`…/auth?return_url=<url>`, "open in app" links).
2. Point them at `<attacker-host>`; compare cookies/headers received with a logged-out baseline.
3. Test login-CSRF: can a link log the victim into the attacker's account (account confusion)?

**Oracle:** header log — session material at `<attacker-host>`; or victim identity switched.

**Controls:** unrelated hosts get nothing.

**Kill rules:** return URL restricted to first-party hosts with exact matching.

**Chains to:** EXT-09, ISO-08 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>AUTH-07 — Auth artifacts in URLs: history, sync, Referer, logs, clipboard, analytics</strong></summary>

**Why it works:** codes, tickets and tracks travel in URLs; WebViews put them in history, sync, `Referer`, analytics events and crash logs.

**Attacker / gesture:** `W`, `P` · `G0` · **Class:** CWE-598

**Steps**

1. Complete a flow on your lab device; then grep: browser history DB, synced history, `Referer` sent from the post-login page to third parties (listener), analytics payloads, device logs.
2. Check whether a _code/ticket_ is still valid when found (single use? short-lived?).

**Oracle:** header log / local artifact containing a live ticket.

**Controls:** the same flow with URL-fragment responses or POST.

**Kill rules:** artifact is dead (used/expired); only local to your own device.

**Chains to:** LOC-06 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>AUTH-08 — In-app auth surface: embedded view versus system auth session; cookie sharing</strong></summary>

**Why it works:** embedded views are phishable (SPF-07) and share cookies with tabs (ISO-03); system sessions (`ASWebAuthenticationSession`, Custom Tabs) isolate the flow.

**Attacker / gesture:** `W` · `G0` · **Class:** CWE-1021 / RFC 8252 §8 guidance

**Steps**

1. Identify which surface renders the login; inspect its header/chrome for the real host; try SPF-07 tricks against it.
2. Test cookie scope between the auth view and content tabs (ISO-03).

**Oracle:** UI-vs-origin pair; header log.

**Kill rules:** system browser session used throughout.

**Prior art:** RFC 8252 (embedded user-agents guidance).

</details>

<details>

<summary><strong>AUTH-09 — Magic-link, QR-login and device-pairing completion: binding to device and session, login CSRF</strong></summary>

**Why it works:** completion URLs (`/magic-link/finish`, `/qr/confirm`) prove only possession of a one-time value; if not bound to the device/session that started it, an attacker can pre-start a flow and have the victim complete it (account linking to the attacker) or complete a victim's.

**Attacker / gesture:** `L`, `A` · `G1` · **Class:** CWE-352 / CWE-384

**Steps**

1. Start the flow on device A (attacker); extract the completion URL/QR; complete it on device B (victim, your second account/device).
2. Check binding: IP, device id, session, short expiry, one-time use; test replay; test completing a flow started by someone else.
3. For universal-link completion, check the association paths (EXT-09) and what the app does with the parameters.

**Oracle:** native result — victim device logged into attacker's session or vice versa (own accounts only).

**Controls:** completion on the same device works; replay fails.

**Kill rules:** strong binding + explicit confirmation naming the account.

**Chains to:** AUTH-10 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>AUTH-10 — Shared account manager across vendor apps (shared keychain / account groups, share-account links)</strong></summary>

**Why it works:** vendor apps pool accounts through a shared keychain group or an account-manager service; share/import/export-style links or intents move accounts between apps.

**Attacker / gesture:** `A`, `L` · `G0–G1` · **Class:** CWE-522

**Steps**

1. Entitlements: keychain access groups and app groups (LOC-01); association paths for share/import links (EXT-09).
2. Craft the import link with your own account's blob (lab); see whether the app imports silently and with what confirmation.
3. As a co-installed app _outside_ the vendor team: attempt to read the account store via exported provider/service (Android) or shared pasteboard/URL types (iOS).

**Oracle:** native result — account/token appears in another app without the vendor's identity.

**Controls:** a vendor-signed app can read; yours cannot.

**Kill rules:** requires same-team signing or root/jailbreak.

**Chains to:** CRD-12, LOC-02 · **Prior art:** no public reference collected.

</details>

<details>

<summary><strong>AUTH-11 — Bridge-minted tokens for arbitrary client or scope</strong></summary>

**Why it works:** the JS bridge exposes `authorize(clientId, scopes)`-style helpers for trusted pages; any bridge reach (BRG-03/05/08/11) therefore mints tokens for attacker-chosen clients.

**Attacker / gesture:** `W`, `F` · `G0–G1` · **Class:** CWE-285

**Steps**

1. From a trusted origin in the lab, call the helper with a self-registered third-party client and with a first-party client; note consent UI and returned fields (token, JWT, user info).
2. After any BRG bypass, repeat from the untrusted origin.

**Oracle:** native result (token) on your own account.

**Controls:** untrusted origin is denied (BRG-02).

**Kill rules:** helper always shows an attributed consent and only for the page's own client.

**Chains to:** BRG-03/05/08/11 · **Prior art:** CVE-2026-44698 / GHSA-7jp2-p2fw-mgvf (bridge exposes an auth token to an untrusted frame — token-leak class).

</details>

<details>

<summary><strong>AUTH-12 — Sibling sweep: repeat any confirmed pattern across every first-party client and app</strong></summary>

**Why it works:** the same SDK and server logic is reused: when one first-party client is exposed, others usually are — usually with _different_ (sometimes broader) scopes.

**Attacker / gesture:** — · **Class:** variant analysis

**Steps**

1. For each client in the AUTH-01 table run AUTH-02 → AUTH-05 with the _least_ effort (one flow each).
2. Record scopes granted vs actually usable on own account (API call per interesting scope).
3. Check other vendor apps on the device for clients embedded in _their_ binaries.

**Oracle:** per-client table with evidence.

**Kill rules:** clients where a vendor app owns the scheme, or the token has no extra value.

**Impact framing:** state the number of affected clients and highest-value scope **actually exercised** — scopes only _listed_ are not impact.

**Prior art:** no public reference collected.

</details>

## Sweeps and chains

* **Sibling sweep:** client × (broker flow, JS bridge, in-app browser flow, QR/magic-link flow).
* **Chains:** AUTH-02 → AUTH-05 (token → session) · BRG-11 → AUTH-11 · AUTH-06 + EXT-09 (open redirect carrying session).
* **Regression lane:** re-fetch client metadata and association files each release; new clients/scopes appear silently.

## Kill rules for this module

* [ ] Token has only third-party-obtainable scopes (anyone can register a client and ask) → no first-party gain.
* [ ] Scheme is owned by a vendor app or the redirect is a verified HTTPS link → no impersonation.
* [ ] Needs the victim to type credentials or approve an _attributed_ prompt → expected behaviour.
* [ ] Scopes only _listed_, never exercised → state as "registered scopes", not impact.
* [ ] Requires jailbreak/root or a modified broker app → kill.
* [ ] Provider revocation is possible only with a secret you do not hold: note it, delete the test account after reporting.

## References

RFC 8252 (OAuth 2.0 for Native Apps) · RFC 7636 (PKCE) · CVE-2026-44698 / GHSA-7jp2-p2fw-mgvf.
