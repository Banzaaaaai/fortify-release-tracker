# Fortify on Demand — Release Tracker

Automated daily tracker for **OpenText Core Application Security (Fortify on Demand)** release notes.
Detects new versions, extracts features / bug fixes / engine versions from PDF release notes, and sends a rich HTML email digest.

## How it works

```
GitHub Cron (09:25 Madrid)
  → scraper.py
      → Fetch index page (microfocus.com/documentation/fortify-on-demand/)
      → For each new version: download PDF, extract text with pypdf
      → Diff against snapshot.json
      → If new versions found: send HTML email
      → Commit updated snapshot.json
```

**Zero-noise:** email only fires when new versions are detected (or `FORCE_NOTIFY=true`).

## Source

| Field        | Value |
|---|---|
| Index URL    | https://www.microfocus.com/documentation/fortify-on-demand/ |
| Release type | `MAJOR` for each new YY.N version |
| Dedup key    | Version string e.g. `26.2` |
| PDF pattern  | `core-appsec-rn-{VER}-en.pdf` |
| Sections     | New features · Bug fixes · Known issues · Engine/rulepack versions |

## Schedule

| Season | UTC offset | Cron (UTC)    | Madrid local |
|--------|-----------|---------------|-------------|
| Summer (CEST) | UTC+2 | `25 7 * * *` | 09:25 |
| Winter (CET)  | UTC+1 | `25 8 * * *` | 09:25 |

DST transitions are handled automatically by `dst_adjuster.yml`.

## Repository files

| File | Description |
|---|---|
| `scraper.py` | Main tracker — fetch, parse, diff, email |
| `snapshot.json` | Known versions (semver-keyed dict) |
| `requirements.txt` | Python deps: requests, bs4, lxml, pypdf |
| `.github/workflows/tracker.yml` | Daily cron · 4-step job |
| `.github/workflows/dst_adjuster.yml` | Auto DST patch · Mar &amp; Oct triggers |

## GitHub Actions secrets required

| Secret | Description |
|---|---|
| `SMTP_HOST` | e.g. `smtp.gmail.com` |
| `SMTP_PORT` | e.g. `587` |
| `SMTP_USER` | Sender email address |
| `SMTP_PASSWORD` | App password |
| `EMAIL_TO` | Comma-separated recipient list |
| `GH_PAT` | Personal Access Token with `workflow` scope (for DST adjuster to push) |
