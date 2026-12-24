# tryban

**Single-file Python Web Application Firewall (WAF)** — inline reverse-proxy with deep multi-layer normalization, statistical behavioral analysis, 5,000+ attack signatures & paths, DDoS-resilient bot verification, and threat intelligence. Zero dependencies.

## Features

- **Two modes:** inline reverse-proxy (inspects before your origin) and log-tailing
- **Deep multi-layer normalization** — multi-decode, Unicode NFKC, homoglyph folding (anti-evasion)
- **Statistical behavioral anomaly detection** — per-parameter online learning
- **5,000+ known-bad paths** + multi-category signatures (SQLi, XSS, RCE, LFI, SSTI, NoSQL, SSRF, XXE, LDAP, webshell…) with libinjection-style SQL tokenization
- **Field-level inspection** — query, form, cookie, JSON, multipart (each value normalized and scoped)
- **L7 DDoS & rate limiting** — per-endpoint limits, scan & path-enumeration detection, brute-force and distributed credential-stuffing detection, concurrent-connection limiting
- **DDoS-resilient bot verification** — JS challenge + optional proof-of-work, headless-browser detection
- **CAPTCHA integration** — hCaptcha / Cloudflare Turnstile
- **TLS fingerprinting (JA3/JA4)** + CDN fingerprint / bot-score headers
- **Request-smuggling detection** (CL/TE), HTTP method hardening, HPP / parameter limits
- **Response leak scanning** — SQL errors, stack traces, directory listings
- **WebSocket frame inspection**
- **Threat intelligence** — 8 public feeds + local lists, fast prefix-bucketed matching
- **GeoIP** allow/deny, honeypot traps, canary tokens, UA-rotation & path-enumeration detection
- **Security response headers**, upstream HTTPS
- **False-positive tuning** — per-path / per-rule exemptions
- **Slowloris protection**, health & statistics endpoints, Telegram alerts
- **Fail-closed design**, pure Python standard library — no pip, single file

## Architecture

tryban runs on your origin server as a complementary layer, not a CDN replacement:

`visitor → Cloudflare/CDN → tryban (reverse-proxy) → web server`

Works behind a CDN (content inspection, bot mitigation, intel) or directly exposed (edge TLS, JA3/JA4, Slowloris protection). L7 DDoS mitigation complements — does not replace — volumetric (L3/L4) protection from your CDN.

## Quick start

    python3 tryban.py --proxy-modu --dinle-port 8443 \
      --ic-host 127.0.0.1 --ic-port 8080 --gercek-uygula

Run without `--gercek-uygula` first (detection-only) to tune false positives, then enable blocking.
Full flags: `python3 tryban.py --proxy-modu --yardim`

## Editions

The **engine and every feature above are 100% open source** (AGPL-3.0). What differs between editions is the **rule book** — the detection content.

| | Free (AGPL-3.0) | Pro / Commercial |
|---|---|---|
| Full engine & all features above | ✓ | ✓ |
| Base signatures (SQLi, XSS, RCE, LFI, Log4Shell, XXE, sensitive-file) | ✓ | ✓ |
| Common bad-path list (~400) | ✓ | ✓ |
| Advanced signatures (NoSQL, SSRF, XPath, SSTI, deserialization, webshell content/behavior, LDAP, prototype pollution, CRLF, extended RCE) | — | ✓ |
| Full exploit-path list (5,000+) | — | ✓ |
| Tuned rules & ongoing rule-book updates | — | ✓ |
| Priority support | — | ✓ |
| License | AGPL-3.0 | Commercial (no AGPL obligation) |

**Free** ships the complete engine and a base rule set — enough to protect a typical site. It does **not** include the advanced signature categories, the full 5,000-path exploit list, rule-book updates, support, or a commercial license.

**Pro** unlocks the full rule book (loaded via `--kural-dosyasi` and `--kotu-yol-dosyasi`), ongoing updates, and support under a commercial license.
Contact: https://t.me/webilah

## Licensing

Dual-licensed:

- **AGPL-3.0** — free to use/modify/distribute; derivatives and network services must also be AGPL.
- **Commercial license** — for organizations that want tryban without AGPL obligations, with the full rule book and support. Contact: https://t.me/webilah

© 2026 anix-crack — all rights reserved for the rule book and commercial licensing.
