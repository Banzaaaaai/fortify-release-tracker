#!/usr/bin/env python3
"""
Fortify on Demand (OpenText Core Application Security) Release Tracker
Scrapes the MicroFocus documentation index, downloads English PDF release notes,
extracts structured content via pypdf, diffs against snapshot, and sends HTML email.

Source : https://www.microfocus.com/documentation/fortify-on-demand/
Dedup  : version string used as dict key (e.g. "26.2")
Priority:
  MAJOR — new YY.N version (e.g. 25.x -> 26.x or .N increment)
  PATCH — plugin / minor doc updates only
"""

import os
import re
import sys
import json
import hashlib
import smtplib
import urllib.request
import urllib.error
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

try:
    import requests
    from bs4 import BeautifulSoup
    from pypdf import PdfReader
    import io
except ImportError as e:
    print(f"Missing dependency: {e}. Run: pip install -r requirements.txt")
    sys.exit(1)

# ── Configuration ────────────────────────────────────────────────────────────
INDEX_URL   = "https://www.microfocus.com/documentation/fortify-on-demand/"
SNAPSHOT    = Path(__file__).parent / "snapshot.json"
FORCE_NOTIFY = os.getenv("FORCE_NOTIFY", "false").lower() == "true"

SMTP_HOST   = os.environ["SMTP_HOST"]
SMTP_PORT   = int(os.environ.get("SMTP_PORT", 587))
SMTP_USER   = os.environ["SMTP_USER"]
SMTP_PASS   = os.environ["SMTP_PASSWORD"]
EMAIL_TO    = [a.strip() for a in os.environ["EMAIL_TO"].split(",")]

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0 Safari/537.36"
    )
}

# Version pattern: YY.N  e.g. 26.2 / 25.4
VERSION_RE = re.compile(r"\b(\d{2}\.\d)\b")


# ── URL helpers ───────────────────────────────────────────────────────────────

def version_to_slug(ver: str) -> str:
    """'26.2' → '262'"""
    return ver.replace(".", "")


def pdf_url_for_version(ver: str) -> str:
    slug = version_to_slug(ver)
    return (
        f"https://www.microfocus.com/documentation/fortify-on-demand/"
        f"{slug}/core-appsec-rn-{ver}-en.pdf"
    )


def index_url_for_version(ver: str) -> str:
    slug = version_to_slug(ver)
    return f"https://www.microfocus.com/documentation/fortify-on-demand/{slug}/"


# ── Release classification ────────────────────────────────────────────────────

def classify_release(version: str, known_versions: list[str]) -> str:
    """
    MAJOR for any new YY.N version.
    PATCH only used for plugin-only doc page entries (no portal PDF).
    """
    return "MAJOR"


def priority_label(release_type: str) -> str:
    return {
        "MAJOR": "🔴 HIGH",
        "MINOR": "🟡 MEDIUM",
        "PATCH": "🔵 OTHER",
    }.get(release_type, "🔵 OTHER")


# ── Index scraper ─────────────────────────────────────────────────────────────

def fetch_index() -> list[dict]:
    """
    Scrape the documentation index page.
    Returns list of dicts: {version, title, index_url, last_update, pdf_url}
    Only includes Portal (main product) entries — skips plugin rows.
    """
    resp = requests.get(INDEX_URL, headers=HEADERS, timeout=20)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "lxml")

    releases = []
    for table in soup.find_all("table"):
        # Find tables that list Portal versions (not plugin tables)
        header_text = table.get_text(" ", strip=True)
        if "Portal" not in header_text and "Release Notes" not in header_text:
            continue
        for row in table.find_all("tr")[1:]:   # skip header row
            cells = row.find_all("td")
            if len(cells) < 3:
                continue
            link_tag = cells[0].find("a")
            if not link_tag:
                continue
            # Link text is just the version number, e.g. "26.2"
            link_text = link_tag.get_text(strip=True)
            href      = str(link_tag.get("href", ""))
            # Extract version from link text or href slug
            m = VERSION_RE.search(link_text) or VERSION_RE.search(href)
            if not m:
                continue
            ver = m.group(1)
            last_update = cells[2].get_text(strip=True) if len(cells) > 2 else ""
            releases.append({
                "version":    ver,
                "title":      f"OpenText Core Application Security (Fortify on Demand) {ver} Release Notes",
                "index_url":  index_url_for_version(ver),
                "pdf_url":    pdf_url_for_version(ver),
                "last_update": last_update,
            })

    # Deduplicate by version (keep first occurrence)
    seen = set()
    unique = []
    for r in releases:
        if r["version"] not in seen:
            seen.add(r["version"])
            unique.append(r)
    return unique


# ── PDF content extractor ─────────────────────────────────────────────────────

def fetch_pdf_text(pdf_url: str) -> str:
    """Download PDF and extract text with pypdf. Returns empty string on failure."""
    try:
        resp = requests.get(pdf_url, headers=HEADERS, timeout=30)
        resp.raise_for_status()
        reader = PdfReader(io.BytesIO(resp.content))
        pages = []
        for page in reader.pages:
            t = page.extract_text()
            if t:
                pages.append(t)
        return "\n".join(pages)
    except Exception as exc:
        print(f"  [WARN] PDF fetch failed for {pdf_url}: {exc}")
        return ""


def parse_pdf_sections(text: str) -> dict:
    """
    Extract structured sections from the raw PDF text.
    Returns dict with keys: features, bug_fixes, known_issues,
                             sast_engine, rulepack
    """
    features     = []
    bug_fixes    = []
    known_issues = []
    sast_engine  = None
    rulepack     = None

    # Engine / rulepack version lines
    for line in text.splitlines():
        line = line.strip()
        m_sast = re.search(r"OpenText\s+(?:SAST|Static\s+Application).*?(\d+\.\d+\.\d+)", line, re.I)
        m_rule = re.search(r"Security Content\s+(\d+\.\d+(?:\.\d+)?)", line, re.I)
        if m_sast and not sast_engine:
            sast_engine = m_sast.group(1)
        if m_rule and not rulepack:
            rulepack = m_rule.group(1)

    # Section-aware bullet extraction.
    # Only switch sections on real numbered headings (e.g. "1.3. New features"),
    # not on TOC entries ("1.3. New features 4") or prose that happens to contain keywords.
    section = None
    for line in text.splitlines():
        stripped = line.strip()
        lower    = stripped.lower()
        # Real section heading: starts with "1.N." and does NOT end with a bare page number
        if re.match(r"1\.\d+\.", stripped) and not re.search(r"\s+\d+$", stripped):
            if "new feature" in lower:
                section = "features"
            elif "bug fix" in lower or "fixed issue" in lower:
                section = "bugs"
            elif "known issue" in lower:
                section = "known"
            else:
                section = None   # untracked section (intro, engine details, etc.)

        if section and len(stripped) > 10 and not re.match(r"1\.\d", stripped):
            if "core application security" in lower:
                continue   # footer line
            if "this pdf was generated" in lower:
                continue
            if lower.startswith("for more information"):
                continue   # cross-reference line
            if section == "features":
                features.append(stripped)
            elif section == "bugs":
                bug_fixes.append(stripped)
            elif section == "known":
                known_issues.append(stripped)

    # Deduplicate while preserving order
    def dedup(lst):
        seen_set = set()
        result = []
        for item in lst:
            if item not in seen_set:
                seen_set.add(item)
                result.append(item)
        return result[:20]   # cap at 20 items per section

    return {
        "features":     dedup(features),
        "bug_fixes":    dedup(bug_fixes),
        "known_issues": dedup(known_issues),
        "sast_engine":  sast_engine,
        "rulepack":     rulepack,
    }


# ── Snapshot helpers ──────────────────────────────────────────────────────────

def load_snapshot() -> dict:
    if SNAPSHOT.exists():
        with open(SNAPSHOT, encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_snapshot(data: dict) -> None:
    with open(SNAPSHOT, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"Snapshot saved: {len(data)} versions")


# ── Email builder ─────────────────────────────────────────────────────────────

COLOR_MAJOR = "#f85149"
COLOR_MINOR = "#d29922"
COLOR_PATCH = "#2196f3"
COLOR_BG    = "#0d1117"
COLOR_SURF  = "#161b22"
COLOR_SURF2 = "#1c2128"
COLOR_BORD  = "#30363d"
COLOR_TEXT  = "#e6edf3"
COLOR_MUTED = "#7d8590"
COLOR_GREEN = "#3fb950"
COLOR_FORTIFY = "#7c4dff"   # Fortify purple brand accent


def version_badge_html(ver: str, rtype: str) -> str:
    color = {"MAJOR": COLOR_MAJOR, "MINOR": COLOR_MINOR, "PATCH": COLOR_PATCH}.get(rtype, COLOR_PATCH)
    label = {"MAJOR": "MAJOR", "MINOR": "MINOR", "PATCH": "PATCH"}.get(rtype, rtype)
    return (
        f'<span style="background:{color};color:#fff;font-family:monospace;'
        f'font-size:11px;padding:2px 8px;border-radius:4px;font-weight:600;">{label}</span>'
        f'&nbsp;&nbsp;'
        f'<span style="background:#1c2128;color:#79c0ff;font-family:monospace;'
        f'font-size:13px;padding:2px 8px;border-radius:4px;border:1px solid #30363d;">v{ver}</span>'
    )


def bullet_list_html(items: list[str], color: str = COLOR_TEXT) -> str:
    if not items:
        return f'<p style="color:{COLOR_MUTED};font-size:12px;margin:4px 0">None listed.</p>'
    rows = "".join(
        f'<li style="margin:5px 0;color:{color};font-size:13px;line-height:1.5">{item}</li>'
        for item in items
    )
    return f'<ul style="margin:6px 0 6px 18px;padding:0">{rows}</ul>'


def engine_badge(label: str, value: str) -> str:
    if not value:
        return ""
    return (
        f'<span style="font-family:monospace;font-size:11px;background:#1c2128;'
        f'border:1px solid #30363d;padding:2px 8px;border-radius:4px;'
        f'color:#79c0ff;margin-right:8px">{label}: {value}</span>'
    )


def build_release_card(r: dict) -> str:
    badge   = version_badge_html(r["version"], r.get("release_type", "MAJOR"))
    pri     = priority_label(r.get("release_type", "MAJOR"))
    engines = (
        engine_badge("SAST engine", r.get("sast_engine") or "")
        + engine_badge("Rulepack",   r.get("rulepack") or "")
    )
    features_html = bullet_list_html(r.get("features", []), COLOR_TEXT)
    bugs_html     = bullet_list_html(r.get("bug_fixes", []),    "#3fb950")
    known_html    = bullet_list_html(r.get("known_issues", []), COLOR_MINOR)

    bugs_section = (
        f'<div style="margin-top:12px">'
        f'<div style="font-size:11px;color:{COLOR_MUTED};text-transform:uppercase;'
        f'letter-spacing:.6px;margin-bottom:4px">Bug fixes</div>'
        f'{bugs_html}</div>'
        if r.get("bug_fixes") else ""
    )

    return f"""
<div style="background:{COLOR_SURF};border:1px solid {COLOR_BORD};border-radius:8px;
            padding:18px 22px;margin-bottom:18px;">
  <div style="display:flex;align-items:center;justify-content:space-between;
              flex-wrap:wrap;gap:8px;margin-bottom:10px;">
    <div>{badge}</div>
    <div style="font-size:11px;color:{COLOR_MUTED}">{pri} &nbsp;·&nbsp; {r.get("last_update","")}</div>
  </div>
  <div style="font-size:12px;color:{COLOR_MUTED};margin-bottom:10px">
    {engines}
  </div>

  <div style="font-size:11px;color:{COLOR_MUTED};text-transform:uppercase;
              letter-spacing:.6px;margin-bottom:4px">New features</div>
  {features_html}

  {bugs_section}

  <div style="margin-top:14px;padding-top:10px;border-top:1px solid {COLOR_BORD}">
    <a href="{r.get('pdf_url','')}"
       style="color:#79c0ff;font-size:12px;font-family:monospace;text-decoration:none">
      ↗ Release Notes PDF
    </a>
    &nbsp;&nbsp;
    <a href="{r.get('index_url','')}"
       style="color:{COLOR_MUTED};font-size:12px;font-family:monospace;text-decoration:none">
      Documentation index
    </a>
  </div>
</div>"""


def build_email_html(new_releases: list[dict], total_known: int) -> str:
    now     = datetime.now().strftime("%Y-%m-%d %H:%M")
    count   = len(new_releases)
    cards   = "\n".join(build_release_card(r) for r in new_releases)
    summary = (
        f'<span style="color:{COLOR_FORTIFY};font-weight:600">{count} new release{"s" if count!=1 else ""}</span>'
        f' detected &nbsp;·&nbsp; {total_known} total tracked'
    )

    return f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:{COLOR_BG};font-family:'IBM Plex Sans',Arial,sans-serif">
<div style="max-width:680px;margin:0 auto;padding:32px 20px 48px">

  <!-- header -->
  <div style="border-bottom:1px solid {COLOR_BORD};padding-bottom:20px;margin-bottom:28px">
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px">
      <span style="width:10px;height:10px;border-radius:50%;background:{COLOR_FORTIFY};
                   box-shadow:0 0 6px {COLOR_FORTIFY};display:inline-block"></span>
      <h1 style="margin:0;font-size:20px;font-weight:700;color:{COLOR_TEXT}">
        Fortify on Demand &mdash; Release Alert
      </h1>
    </div>
    <div style="font-family:monospace;font-size:12px;color:{COLOR_MUTED}">
      OpenText Core Application Security &nbsp;·&nbsp; {now} &nbsp;·&nbsp; {summary}
    </div>
  </div>

  <!-- release cards -->
  {cards}

  <!-- footer -->
  <div style="margin-top:32px;padding-top:16px;border-top:1px solid {COLOR_BORD};
              font-family:monospace;font-size:11px;color:{COLOR_MUTED};text-align:center">
    fortify-release-tracker &nbsp;·&nbsp;
    <a href="{INDEX_URL}" style="color:{COLOR_MUTED};text-decoration:none">
      microfocus.com/documentation/fortify-on-demand
    </a>
    &nbsp;·&nbsp; {now}
  </div>

</div></body></html>"""


# ── Email sender ──────────────────────────────────────────────────────────────

def send_email(subject: str, html_body: str) -> None:
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"]    = SMTP_USER
    msg["To"]      = ", ".join(EMAIL_TO)
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
        server.ehlo()
        server.starttls()
        server.login(SMTP_USER, SMTP_PASS)
        server.sendmail(SMTP_USER, EMAIL_TO, msg.as_string())
    print(f"Email sent to {EMAIL_TO}")


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    print(f"=== Fortify Release Tracker  {datetime.now().isoformat()} ===")

    # 1. Load snapshot
    snapshot = load_snapshot()
    print(f"Snapshot loaded: {len(snapshot)} known versions")

    # 2. Fetch index page
    print(f"Fetching index: {INDEX_URL}")
    try:
        current_releases = fetch_index()
    except Exception as exc:
        print(f"[ERROR] Index fetch failed: {exc}")
        sys.exit(1)

    print(f"Found {len(current_releases)} version(s) on index page")

    # Guard: if zero results, treat as parse error
    if len(current_releases) == 0:
        print("[ERROR] Zero releases parsed — possible page structure change. Aborting.")
        sys.exit(1)

    # 3. Diff
    new_releases = []
    for rel in current_releases:
        ver = rel["version"]
        if ver not in snapshot:
            print(f"  NEW: {ver}")
            # Fetch and parse PDF
            print(f"    Fetching PDF: {rel['pdf_url']}")
            pdf_text  = fetch_pdf_text(rel["pdf_url"])
            sections  = parse_pdf_sections(pdf_text)
            entry = {
                "version":      ver,
                "title":        rel["title"],
                "pdf_url":      rel["pdf_url"],
                "index_url":    rel["index_url"],
                "last_update":  rel["last_update"],
                "date_iso":     datetime.now().strftime("%Y-%m"),
                "release_type": classify_release(ver, list(snapshot.keys())),
                "sast_engine":  sections["sast_engine"],
                "rulepack":     sections["rulepack"],
                "features":     sections["features"],
                "bug_fixes":    sections["bug_fixes"],
                "known_issues": sections["known_issues"],
            }
            snapshot[ver] = entry
            new_releases.append(entry)
        else:
            print(f"  KNOWN: {ver}")

    # 4. Send email if new releases found (or FORCE_NOTIFY)
    if new_releases or FORCE_NOTIFY:
        if FORCE_NOTIFY and not new_releases:
            # Send latest known release as demo
            latest = sorted(snapshot.keys(), reverse=True)[:1]
            new_releases = [snapshot[v] for v in latest]
            print(f"FORCE_NOTIFY: using latest known release(s): {latest}")

        count   = len(new_releases)
        subject = (
            f"[Fortify FoD] {count} New Release{'s' if count!=1 else ''}: "
            + ", ".join(r['version'] for r in new_releases)
        )
        html = build_email_html(new_releases, len(snapshot))
        print(f"Sending email: {subject}")
        send_email(subject, html)
    else:
        print("No new releases — no email sent.")

    # 5. Save updated snapshot
    save_snapshot(snapshot)
    print("=== Done ===")


if __name__ == "__main__":
    main()
