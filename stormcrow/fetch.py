"""RSS and Atom fetches. One attempt per call; 429s bump eligibility later."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html import unescape
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .config import USER_AGENT


@dataclass
class FetchResult:
    articles: list[dict[str, Any]]
    etag: str | None
    error: str | None
    retry_after_s: float | None
    not_modified: bool = False


def _parse_ts(text: str | None) -> datetime | None:
    if not text:
        return None
    raw = text.strip()
    try:
        if raw.endswith("Z"):
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)
        if "T" in raw:
            dt = datetime.fromisoformat(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError, IndexError):
        return None


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _strip_tags(text: str) -> str:
    out: list[str] = []
    skip = False
    for ch in text:
        if ch == "<":
            skip = True
            continue
        if ch == ">":
            skip = False
            continue
        if not skip:
            out.append(ch)
    return " ".join(unescape("".join(out)).split())


def parse_feed(xml_bytes: bytes, source: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return items
    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        pub = _parse_ts(item.findtext("pubDate"))
        desc = _strip_tags(item.findtext("description") or "")
        if not title:
            continue
        items.append(
            {
                "source": source,
                "title": title,
                "url": link,
                "published": _iso(pub),
                "summary": desc[:800],
            }
        )
    ns = {"a": "http://www.w3.org/2005/Atom"}
    for entry in root.findall(".//{http://www.w3.org/2005/Atom}entry"):
        title = (entry.findtext("{http://www.w3.org/2005/Atom}title") or "").strip()
        link_el = entry.find("{http://www.w3.org/2005/Atom}link")
        link = ""
        if link_el is not None:
            link = (link_el.get("href") or "").strip()
        pub = _parse_ts(
            entry.findtext("{http://www.w3.org/2005/Atom}updated")
            or entry.findtext("{http://www.w3.org/2005/Atom}published")
        )
        # GitHub commit Atom puts the message body in <content>, not <summary>.
        desc = _strip_tags(entry.findtext("{http://www.w3.org/2005/Atom}summary") or "")
        if not desc:
            desc = _strip_tags(entry.findtext("{http://www.w3.org/2005/Atom}content") or "")
        if not title:
            continue
        items.append(
            {
                "source": source,
                "title": title,
                "url": link,
                "published": _iso(pub),
                "summary": desc[:1200],
            }
        )
    # Silence unused ns for older parsers
    _ = ns
    return items


def _retry_after(header: str | None) -> float | None:
    if not header:
        return None
    try:
        return float(header.strip())
    except ValueError:
        return None


def parse_openjdk_advisories(html: str, source: str) -> list[dict[str, Any]]:
    """OpenJDK publishes dated advisory pages, not an RSS feed."""
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for day in re.findall(r'href="(\d{4}-\d{2}-\d{2})"', html):
        if day in seen:
            continue
        seen.add(day)
        items.append(
            {
                "source": source,
                "title": f"OpenJDK vulnerability advisory {day}",
                "url": f"https://openjdk.org/groups/vulnerability/advisories/{day}",
                "published": f"{day}T16:00:00Z",
                "summary": f"OpenJDK vulnerability advisory published {day}.",
            }
        )
    return items


def parse_github_advisories(payload: bytes, source: str) -> list[dict[str, Any]]:
    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return []
    if not isinstance(data, list):
        return []
    items: list[dict[str, Any]] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        cve = str(row.get("cve_id") or "").strip()
        ghsa = str(row.get("ghsa_id") or "").strip()
        summary = str(row.get("summary") or "").strip()
        title = summary or ghsa or cve or "GitHub security advisory"
        if cve and not title.upper().startswith(cve.upper()):
            title = f"{cve}: {title}"
        elif ghsa and ghsa not in title:
            title = f"{ghsa}: {title}"
        severity = str(row.get("severity") or "").strip()
        description = _strip_tags(str(row.get("description") or ""))
        bits = [bit for bit in (severity, summary, description) if bit]
        published = str(row.get("published_at") or row.get("updated_at") or "").strip()
        if published and not published.endswith("Z"):
            published = _iso(_parse_ts(published)) or published
        url = str(row.get("html_url") or "").strip()
        if not url and ghsa:
            url = f"https://github.com/advisories/{ghsa}"
        items.append(
            {
                "source": source,
                "title": title[:300],
                "url": url,
                "published": published or None,
                "summary": " ".join(bits)[:1200],
            }
        )
    return items


def fetch_feed(url: str, source: str, etag: str | None) -> FetchResult:
    accept = "application/rss+xml, application/atom+xml, application/xml, text/xml, */*"
    if "api.github.com/" in url:
        accept = "application/vnd.github+json"
    headers = {"User-Agent": USER_AGENT, "Accept": accept}
    if etag:
        headers["If-None-Match"] = etag
    req = Request(url, headers=headers)
    try:
        with urlopen(req, timeout=25) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            if status == 304:
                return FetchResult([], etag, None, None, not_modified=True)
            body = resp.read()
            new_etag = resp.headers.get("ETag")
            if "api.github.com/repos/" in url and "security-advisories" in url:
                articles = parse_github_advisories(body, source)
            elif "openjdk.org/groups/vulnerability/advisories" in url:
                articles = parse_openjdk_advisories(body.decode("utf-8", "replace"), source)
            else:
                articles = parse_feed(body, source)
            return FetchResult(articles, new_etag, None, None)
    except HTTPError as err:
        if err.code == 304:
            return FetchResult([], etag, None, None, not_modified=True)
        retry = _retry_after(err.headers.get("Retry-After") if err.headers else None)
        return FetchResult([], None, f"HTTP {err.code}", retry)
    except (URLError, TimeoutError, OSError) as err:
        return FetchResult([], None, str(err), None)
