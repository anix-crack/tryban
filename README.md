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

## Rule book

The core **engine** is open source (AGPL-3.0). The advanced **rule book** — full signature set, exploit path lists, and tuned rules — is **not public**. Contact me to obtain it: **t.me/webilah**

## Licensing

Dual-licensed:

- **AGPL-3.0** — free to use/modify/distribute; derivatives and network services must also be AGPL.
- **Commercial license** — for organizations that want tryban without AGPL obligations, with support. Contact: **t.me/webilah**

© 2026 anix-crack — all rights reserved for the rule book and commercial licensing.
