<div align="center">

# 🛡️ headerscan

### Your site is probably missing half its security headers. Find out which.

**A zero-dependency security-header auditor. It grades a site A–F and
gives you the exact header to add for every point you lost.**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python&logoColor=white)
![Licence](https://img.shields.io/badge/Licence-MIT-green?style=flat-square)
![Dependencies](https://img.shields.io/badge/Dependencies-none-orange?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-14%20passing-brightgreen?style=flat-square)

</div>

---

## Why I built this

Security headers are the cheapest hardening there is — a few lines of
server config that blunt XSS, clickjacking, downgrade attacks and MIME
sniffing. Yet most sites ship with half of them missing, and the scanners
that tell you so bury the answer in jargon.

**headerscan** gives you a grade, a score out of 100, and for every gap:
what is missing, why it matters in plain English, and the exact fix line
to paste into your config.

## What it checks

| Check | Points | What it stops |
|---|---:|---|
| Content-Security-Policy | 25 | Injected scripts (XSS) loading attacker code |
| Strict-Transport-Security | 20 | HTTPS downgrade on a hostile network |
| X-Frame-Options / frame-ancestors | 15 | Clickjacking via invisible embeds |
| X-Content-Type-Options | 10 | MIME sniffing turning uploads into scripts |
| Referrer-Policy | 10 | Full URLs (and tokens in them) leaking to other sites |
| Permissions-Policy | 10 | Camera/mic/location left open to embeds |
| Information disclosure | 10 | Server version banners advertising known CVEs |

It does not just check presence — a CSP weakened by `'unsafe-inline'`,
a wildcard script source, or an HSTS `max-age` of one day earns partial
credit and a warning explaining why.

## Quick start

```bash
git clone https://github.com/mugeesgotmug/headerscan.git
cd headerscan

python3 headerscan.py yoursite.example        # grade a live site
python3 headerscan.py yoursite.example --json # machine-readable report
```

No installs. Python 3.10+ standard library only.

```
[✗] Content-Security-Policy (0/25)
    Missing. Without a CSP, an injected script (XSS) can run with
    nothing to stop it loading attacker code or exfiltrating data.
    Fix: Content-Security-Policy: default-src 'self'; script-src 'self';
    object-src 'none'; base-uri 'self'
[✗] Strict-Transport-Security (0/20)
    Missing. A first visit (or a stripped link) can be downgraded to
    plain HTTP by a network attacker.
    Fix: Strict-Transport-Security: max-age=31536000; includeSubDomains
[✓] X-Content-Type-Options (10/10)
    nosniff set — browsers will not guess a different content type.
...
Grade: F   Score: 15/100
```

## Handy extras

```bash
# Audit saved headers offline (e.g. curl -I output) — no network at all
curl -sI https://yoursite.example > headers.txt
python3 headerscan.py --headers-file headers.txt

# Fail a CI build if the grade slips below B
python3 headerscan.py yoursite.example --fail-below B
```

## Tests

```bash
python3 -m unittest discover -s tests
```

## Roadmap

- [ ] Cookie flags check (Secure / HttpOnly / SameSite)
- [ ] Cross-Origin-Opener/Resource-Policy checks
- [ ] Server-specific fix snippets (nginx, Apache, Cloudflare)
- [ ] Compare two scans and diff the grade

## Authorised use

Only scan sites you own or have permission to test. headerscan makes one
ordinary GET request and reads the response headers — nothing more — but
the permission rule still applies.

---

Part of a series of small, defensive security tools:
[phishguard](https://github.com/mugeesgotmug/phishguard) ·
[passforge](https://github.com/mugeesgotmug/passforge) · headerscan

MIT licence — see [LICENSE](LICENSE).
