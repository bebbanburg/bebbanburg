<p align="center">
  <img src="docs/banner.svg" alt="bebbanburg: self-hosted bot protection for your website" width="100%">
</p>

<p align="center">
  <a href="https://github.com/bebbanburg/bebbanburg/actions/workflows/ci.yml"><img src="https://github.com/bebbanburg/bebbanburg/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white" alt="Go 1.26">
  <img src="https://img.shields.io/badge/rules-SQLite-003B57?logo=sqlite&logoColor=white" alt="SQLite">
  <img src="https://img.shields.io/badge/single-binary-6E56CF" alt="single binary">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e" alt="MIT"></a>
</p>

<p align="center">
  <b>Keep scrapers, scanners and AI crawlers off your site without sending your visitors to a third party.</b><br>
  bebbanburg sits in front of your website, fingerprints every connection, knows what real browsers look like,<br>
  and quietly checks everyone else. Real visitors pass once and never notice.
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-what-it-looks-at">What it looks at</a> ·
  <a href="#-configuration">Configuration</a> ·
  <a href="#-deploying">Deploying</a>
</p>

---

## ✨ Why bebbanburg

Most bot protection lives in a CDN you don't control. bebbanburg is the same idea as one
Go binary you run yourself. Because it terminates TLS on its own, it sees everything a
CDN sees: the TLS handshake, the HTTP/2 framing and, on Linux, the TCP SYN. It checks
all of that against recordings of real browsers and millions of reputation records,
then sends anything it isn't sure about through a one-second invisible check.

It was built to replace Cloudflare's bot protection on a personal site, so the defaults
favour **never bothering a real visitor** over blocking everything.

<p align="center">
  <img src="docs/challenge.png" alt="The check visitors see for about a second" width="640"><br>
  <sub>What a visitor sees, for about a second, once a day.</sub>
</p>

## 📊 At a glance

<table>
  <tr>
    <td align="center" width="25%"><h2>3.32 M</h2>IP ranges from 124 lists</td>
    <td align="center" width="25%"><h2>690 K</h2>country ranges</td>
    <td align="center" width="25%"><h2>580 K</h2>ASN ranges</td>
    <td align="center" width="25%"><h2>4,287</h2>known bots</td>
  </tr>
  <tr>
    <td align="center"><h2>13,072</h2>known TLS and TCP fingerprints</td>
    <td align="center"><h2>142</h2>scored signals</td>
    <td align="center"><h2>76</h2>in-browser checks</td>
    <td align="center"><h2>778</h2>trap paths</td>
  </tr>
  <tr>
    <td align="center"><h2>4.6 M</h2>database rows in 34 tables</td>
    <td align="center"><h2>121</h2>feed sources</td>
    <td align="center"><h2>170 MB</h2>memory, everything loaded</td>
    <td align="center"><h2>281</h2>tests across the repos, plus 8 fuzzers</td>
  </tr>
</table>

<sub>Measured on a fresh install after one <code>feeds update</code>. Every rule and number above lives in SQLite and can be edited.</sub>

## 🧭 How a request is decided

```mermaid
flowchart LR
    A([visitor]) --> B[TLS, HTTP/2, TCP<br/>fingerprints]
    B --> C{gate}
    C -- "ban, trap, honeypot, unknown host, rate rule" --> X[deny]
    C -- "allowlisted IP" --> OK[admit]
    C --> D{identify}
    D -- "verified bot, admit rule" --> OK
    D -- "denied bot, deny rule" --> X
    D --> E[score<br/>fingerprints, consistency,<br/>reputation]
    E -- "valid clearance" --> OK
    E -- "score over deny_at" --> X
    E --> F[invisible check]
    F -- pass --> OK
    F -- "weak signals only" --> G[Continue button] --> OK
    F -- fail --> X
```

## 🔍 What it looks at

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🔐 Network fingerprints</h3>
      JA4 and JA3 from the TLS handshake, the HTTP/2 fingerprint (settings, window, priority,
      header order) and the TCP SYN (JA4T, p0f, Satori). The ClientHello's key material too, which
      JA4 can't see: Chrome makes a second X25519 key for its post-quantum share, Firefox reuses
      one, and Go's TLS, uTLS and the impersonation libraries get it backwards. A client claiming
      to be Chrome has to look like Chrome on every layer at once.
    </td>
    <td width="50%" valign="top">
      <h3>🧪 Real-browser ground truth</h3>
      Every Chrome from 45 to 160, every Firefox from 45 to 161, Edge, Brave, Opera and Vivaldi,
      recorded against our own capture server, each checked against its own version. Safari from public real-device captures. New versions are
      learned automatically as real visitors pass.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <h3>🤖 Bots, good and bad</h3>
      About 7,000 catalogued bots with a policy per category. Googlebot, Bingbot and link
      previews are verified by IP range, ASN or reverse DNS, so a fake "Googlebot" gets caught.
      Previews that can't be verified (Slack, iMessage, Discord) get a card with only the page's
      title and Open Graph tags. Google Translate's site proxy is let through from Google's
      published fetcher ranges. AI crawlers and SEO tools are denied by default.
    </td>
    <td valign="top">
      <h3>🌍 IP intelligence</h3>
      Abuse lists, scanners, Tor, VPN and proxy exits, datacenters and clouds, ASN reputation,
      country rules and optional CrowdSec. Mobile carriers get short bans so one bot can't lock
      out a whole carrier NAT.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <h3>🧩 The invisible check</h3>
      A PBKDF2 proof of work run natively through WebCrypto in a Web Worker (no WebAssembly,
      no slowdown without JIT), a per-request probe that only a real layout engine can
      answer, and 82 checks scored on the server: automation (CDP, WebDriver, Playwright), patched
      browser APIs, and a User-Agent that lies about its engine, OS, fonts, hardware or CPU.
      The verify request's headers and client hints have to match what the page's own script saw,
      and one browser's signals replayed from many networks are noticed too. Each install serves
      its own copy of the script with its own payload keys, rotated daily, so a solver written
      against the public source sends nothing the server reads. At startup and at each daily
      rotation the server sends a recorded real Chrome through the whole check and alerts if it
      would not pass. The proof of work gets harder for a suspicious score, for a client that
      failed or left pages unsolved, and for everyone during a surge of checks.
    </td>
    <td valign="top">
      <h3>🎨 Pixel truth</h3>
      A fixed WebGL scene is hashed. Software renderers draw it the same everywhere, so a server
      browser claiming a real GPU is caught, and real GPU hashes are learned from clean visits.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <h3>🍪 After the check</h3>
      A clearance cookie bound to the browser's TLS stack and network. A beacon on every page
      revokes cookies copied into scripts, reading-pace limits stop crawlers, and honeypot links,
      trap paths and a CrowdSec-style probe bucket ban scanners. Repeat offenders get longer bans.
    </td>
    <td valign="top">
      <h3>⚡ Serving</h3>
      Reverse proxy with pooled connections and a careful cache, or a static folder with brotli,
      ETags and security headers. Let's Encrypt, session resumption across restarts, and banned
      IPs dropped before the TLS handshake.
    </td>
  </tr>
</table>

## 📈 Dashboard

The admin port serves a live dashboard: decisions per hour, top reasons, clients, networks,
paths and fingerprints, and the latest blocks with one-click "allow IP" and "allow browser".

<p align="center">
  <img src="docs/dashboard.png" alt="bebbanburg dashboard" width="900">
</p>

Below the decisions, the configuration history lists every change with what it touched and a
restore button.

Every block page and failed check shows a reference. When a real visitor sends you one,
`POST /events/{ref}/allow` (or the button above) lets them in and lifts their ban.
Set `alert_webhook` to get a Slack or Discord message when checks start failing in bulk,
which usually means a browser update tripped a check.

## 🚀 Quick start

```sh
go build -o bebbanburg ./cmd/bebbanburg
cp bebbanburg.example.json bebbanburg.json         # point it at your upstream or a static folder
./bebbanburg -config bebbanburg.json feeds update  # first download, under two minutes
./bebbanburg -config bebbanburg.json
```

Feeds come from [intel](https://github.com/bebbanburg/intel): every public list already
parsed, refreshed every six hours and signed, so an install downloads one verified bundle
instead of fetching each source. Anything not in the bundle, including your own feeds, is
fetched directly, and so is everything if the bundle is unreachable or more than three days
old. Set `feeds_source` to `direct` to always fetch the sources yourself.

bebbanburg starts in **observe** mode: it logs every decision and blocks nothing. Watch it
for a day, then switch it on:

```sh
curl '127.0.0.1:9090/events?limit=20'                    # what would have happened
curl -X PUT --data enforce 127.0.0.1:9090/settings/mode  # enforce
```

## ⚙️ Configuration

`bebbanburg.json` holds only what is needed to start. Everything else lives in
`data/bebbanburg.db` and is reloaded within five seconds of a change.

<details>
<summary><b>bebbanburg.json</b></summary>
<br>

| Key | Meaning |
|---|---|
| `listen` | HTTPS address, default `:443` |
| `http_listen` | HTTP address for redirects and Let's Encrypt, e.g. `:80` |
| `admin_listen` | admin API, e.g. `127.0.0.1:9090` (a public address needs `admin_token`) |
| `admin_token` | bearer token for the admin API |
| `upstream` or `static_dir` | proxy to a backend, or serve a folder |
| `cache_mb` | upstream response cache, default 64, `-1` turns it off |
| `static_cache_mb` | memory for compressed static files, default 64 |
| `beacon` | `true` if your upstream pages include `<script src="/.bebbanburg/b.js" defer></script>` |
| `data_dir` | database, secret and certificates, default `data` |
| `tls.autocert_hosts` | domains for Let's Encrypt (needs `http_listen: ":80"`) |
| `tls.cert_file`, `tls.key_file` | your own certificate |

</details>

<details>
<summary><b>Rules and settings</b></summary>
<br>

| Table | What it holds |
|---|---|
| `settings` | 73 settings: mode, thresholds, difficulty, clearance, rate limits, bans, alerts, robots.txt, honeypot. Each has a note. |
| `weights` | 184 signals. `0` turns one off; `soft` means it can challenge but never deny. |
| `ip_rules` | manual allow and deny by IP or CIDR, plus bans bebbanburg saved |
| `bot_policy`, `bot_overrides` | what to do per bot category (39 of them) or per bot |
| `policy_rules` | admit, challenge, deny or score by method, path, query, User-Agent, header, ASN, country, IP feed or a [rule expression](#-rules). Presets for git over HTTPS, `go get` and container registries are there, turned off. |
| `rate_rules` | rate limits per IP, network, header, cookie or any mix, for requests an expression picks |
| `config_versions` | every configuration that loaded, for diff and restore |
| `exempt_paths`, `trap_paths` | paths that skip the check, paths that ban |
| `country_rules` | deny or score a country |
| `feeds` | every data source with its URL, format, category, score and refresh interval |
| `allowlist` | real-browser fingerprints, recorded or learned |

The ones you will touch first: `mode`, `deny_at` (100), `clearance_hours` (24),
`pow_cost` and `pow_range` (2000 and 160), `rate_rps` and `rate_burst` (10 and 60), `honeypot_path`,
`robots_txt`, `site_name`, `deny_contact` (shown on block pages), `imprint_url` and
`privacy_url` (linked from the challenge and block pages) and `alert_webhook`.

</details>

<details>
<summary><b>Admin API</b></summary>
<br>

Send `Authorization: Bearer <admin_token>` when a token is set. Browsers get a login prompt
(any user name, the token as password). Requests from other sites are refused.

| Endpoint | |
|---|---|
| `GET /` | the dashboard (`?hours=168` for a week) |
| `GET /stats` | counters and dataset sizes |
| `GET /metrics` | the same counters for Prometheus |
| `GET /events?limit=&action=&ip=&ref=` | recent decisions and their reasons |
| `POST /events/{ref}/allow` | `{"what":"ip"}` or `{"what":"fingerprint"}`: let a blocked visitor in |
| `POST /bans/clear` | lift automatic bans, all or `{"source":"behavior"}` |
| `GET /lookup?ip=&ua=` | how an IP and User-Agent would be judged |
| `GET /settings`, `PUT /settings/{key}` | read and change settings |
| `POST /ip-rules`, `POST /ip-rules/remove` | `{"cidr":"203.0.113.0/24","action":"deny"}` |
| `GET /allowlist`, `GET /unlisted` | browser fingerprints, known and unknown |
| `POST /allowlist/promote`, `POST /allowlist/remove` | edit the allowlist |
| `GET /feeds`, `POST /feeds/update` | feed status, refresh now |
| `GET /gpu` | learned GPU pixel hashes |
| `GET /export/blocklist.txt` | current bans, one per line |
| `GET /policy-rules`, `PUT` or `DELETE /policy-rules/{name}` | policy rules; `PUT` changes only the fields you send |
| `GET /rate-rules`, `PUT` or `DELETE /rate-rules/{name}` | rate rules, the same way |
| `GET /rules/fields`, `POST /rules/check` | expression fields; `{"expr":"...","request":{"url":"...","ip":"..."}}` checks one and tries it |
| `GET /config/versions`, `GET /config/versions/{id}/diff?against=` | configuration history and what changed |
| `POST /config/versions/{id}/restore` | make an old configuration live again |
| `POST /reload` | reload rules now |

Your backend receives the verdict as request headers: `X-Bebbanburg-Action`, `-Score`,
`-Reasons`, `-Ja4`, `-H2`, `-Asn`, `-Country` and more. Copies sent by the client are removed.

</details>

## 📜 Rules

Policy and rate rules take expressions in the
[Cloudflare Rules language](https://developers.cloudflare.com/ruleset-engine/rules-language/),
so a custom rule copied from a Cloudflare dashboard works as it is.

```sh
# the WordPress login, for the office only
curl -X PUT 127.0.0.1:9090/policy-rules/wp-login -d '{"action": "deny",
  "expr": "http.request.uri.path eq \"/wp-login.php\" and not ip.src in {203.0.113.0/24}"}'

# over 10 login posts a minute from one client: check it, and keep checking for 10 minutes
curl -X PUT 127.0.0.1:9090/rate-rules/login -d '{"action": "challenge", "keys": "ip",
  "requests": 10, "period_seconds": 60, "timeout_seconds": 600,
  "expr": "http.request.method eq \"POST\" and http.request.uri.path wildcard \"*/login*\""}'
```

| | |
|---|---|
| Operators | `eq` `ne` `lt` `le` `gt` `ge` `contains` `matches` `wildcard` `strict wildcard` `in`, `and` `or` `xor` `not`, and their symbol forms |
| Values | strings, raw strings `r"..."`, numbers, IPs and networks, sets `{...}` with ranges `80..90`, `$name` for any IP feed |
| Functions | `lower` `upper` `len` `starts_with` `ends_with` `url_decode` `any` `all` |
| Request | `http.request.method`, `.uri`, `.uri.path`, `.uri.query`, `.full_uri`, `.version`, `.headers["name"]`, `.cookies["name"]`, `.uri.args["name"]`, `http.host`, `http.user_agent`, `http.referer`, `ssl` |
| Client | `ip.src`, `ip.src.asnum`, `ip.src.country`, `cf.client.bot` (a bot proven by its IP), `cf.bot_management.ja4`, `.ja3_hash` |
| bebbanburg's own | `bebbanburg.ua.family`, `.ua.browser`, `.ua.os`, `.ua.mobile`, `bebbanburg.tcp.os`, `bebbanburg.h2`, `bebbanburg.cleared` |

A rate rule counts the requests its expression picks, per key, over a sliding period. Keys
are any mix of `ip`, `asn`, `country`, `host`, `path`, `ja4`, `h2`, `ua`, `header:Name`,
`cookie:Name` and `query:name`. Over the limit it answers 429 with `Retry-After`, denies,
challenges clients without a clearance, or only logs. Three examples ship turned off.

Every configuration that loads, whether changed through the API, the dashboard or any SQLite
tool, is kept as a version. A restore makes an old one live again as a new version, and is
refused if that version no longer loads. Bans and learned fingerprints are data, not
configuration, so a restore leaves them alone. From a shell, also when the admin port is out
of reach:

```sh
./bebbanburg config versions          # history with what each change touched
./bebbanburg config diff 41           # rows added, removed and changed by version 41
./bebbanburg config restore 40        # back to version 40
```

## 🛰️ Deploying

- Put bebbanburg **directly on the public interface**. Behind a CDN or load balancer it
  would see their TLS and IP instead of your visitors'.
- Linux is the best fit: TCP fingerprinting and zero-downtime upgrades (`SO_REUSEPORT`)
  need it.
- On a small VPS, set `GOMEMLIMIT=256MiB`.
- Requests for a host name your certificate doesn't cover are denied, so the backend's
  other virtual hosts stay unreachable through bebbanburg.
- Feed readers, webhooks and API clients can't run the check: list their paths in
  `exempt_paths` or add a `policy_rules` row.

<details>
<summary><b>systemd unit</b></summary>
<br>

```ini
[Unit]
Description=bebbanburg
After=network-online.target

[Service]
WorkingDirectory=/opt/bebbanburg
ExecStart=/opt/bebbanburg/bebbanburg -config /opt/bebbanburg/bebbanburg.json
Environment=GOMEMLIMIT=256MiB
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

</details>

## 🧱 Limits

- A real browser driven by carefully hidden automation can still get through. Rate
  limits, reading-pace checks and IP reputation are the backstop.
- Exact TLS and HTTP/2 copies (curl_cffi and friends) pass the passive layers, which is
  why everyone takes the invisible check once by default.
- Visitors with JavaScript turned off can't pass the check, unless `nojs_challenge` is on.
  Then a known browser fingerprint with a clean IP can pass by waiting a few seconds. It is
  off by default because an exact TLS copy can pass that way too.

## 🛠️ Development

```sh
go test -race ./...                                  # 251 tests, including end-to-end TLS and HTTP/2
go test -fuzz FuzzCompile ./internal/rulex           # one of 3 fuzz targets here
```

Browser checks are regression-tested with submissions captured from real Chrome and
Firefox. The challenge script itself is tested in headless Chrome in its own repo.

```
cmd/bebbanburg       server and feeds command
cmd/fpcapture        capture server for tools/recorder
internal/engine      request pipeline, challenge endpoints, admin API
internal/challenge   challenge page, tokens, clearance, browser checks
internal/feeds       feed download and parsers
internal/store       schema, rules, settings and their history
internal/rulex       rule expressions in the Cloudflare Rules language
internal/...         ipset, iprep, asn, geo, bots, knownfp, allowlist, gpu,
                     ratelimit, cache, static
```

## 🏰 The Bebbanburg repos

| Repo | What it is |
|---|---|
| [bebbanburg](https://github.com/bebbanburg/bebbanburg) | This one: the server, with everything included |
| [challenge](https://github.com/bebbanburg/challenge) | The in-browser check in TypeScript, and the per-install renaming of its payload |
| [fingerprint](https://github.com/bebbanburg/fingerprint) | JA4, JA3, HTTP/2 and TCP SYN fingerprinting, and the TLS-terminating listener |
| [intel](https://github.com/bebbanburg/intel) | The published feed bundle, rebuilt every six hours by `feeds export` |
| [ua](https://github.com/bebbanburg/ua) | User-agent parser built for bot detection, with header consistency checks |

To work on several at once, clone them side by side and add a `go.work`:

```sh
go work init ./bebbanburg ./challenge ./fingerprint ./ua
```

## 📄 License

MIT, see [LICENSE](LICENSE). JA4T (TCP fingerprinting) falls under the FoxIO License,
which allows non-commercial use; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
Feed data comes from its publishers under their own licenses.
