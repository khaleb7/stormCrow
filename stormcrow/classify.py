"""Classify security headlines and upstream commits for StormCrow early warning."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import (
    ADVISORY_SOURCE_TAGS,
    COMMIT_SOURCE_TAGS,
    DISTRO_RELEASE_SOURCES,
    STACK_GATED_SOURCES,
)


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
DEFAULT_MAX_AGE_HOURS = 48.0

# Named campaigns collapse many outlet rewrites into one finding.
TOPIC_CAMPAIGNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("nginx2root", re.compile(r"nginx\s*2\s*root|nginx2root", re.I)),
    ("nginx2shell", re.compile(r"nginx\s*2\s*shell|nginx2shell", re.I)),
    ("phpaftershell", re.compile(r"php\s*after\s*shell|phpaftershell", re.I)),
    ("java4shell", re.compile(r"java\s*4\s*shell|java4shell", re.I)),
    ("nginx-http2", re.compile(r"nginx.{0,40}http/?2|http/?2.{0,40}nginx", re.I)),
)

PRIMARY_TAG_ORDER = (
    "eks",
    "bottlerocket",
    "rke2",
    "k3s",
    "aks",
    "kubernetes",
    "linux",
    "rancher",
    "nginx",
    "traefik",
    "containerd",
    "runc",
    "openssl",
    "java",
    "php",
    "nodejs",
    "aws",
    "azure",
)

# Stricter than news — ordinary "fix:" commits must not alert.
COMMIT_SECURITY_PATTERNS = (
    re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    re.compile(r"\bvulnerabilit(?:y|ies)\b", re.I),
    re.compile(r"\bsecurity fix\b|\bsecurity:?\s", re.I),
    re.compile(r"\buse[\s-]after[\s-]free\b|\bUAF\b", re.I),
    re.compile(r"\b(?:heap|stack|buffer|byte|integer)?\s*overflow\b", re.I),
    re.compile(r"\bout[\s-]of[\s-]bounds\b|\bOOB\b", re.I),
    re.compile(r"\bprivilege(?:s)? escalation\b|\bpriv(?:ilege)?[\s-]?esc\b", re.I),
    re.compile(r"\bremote code execution\b|\bRCE\b", re.I),
    re.compile(r"\bdouble[\s-]free\b", re.I),
    re.compile(r"\bnull[\s-]pointer\b|\bnull deref", re.I),
    re.compile(r"\binjection\b|\bsanitize\b", re.I),
    re.compile(r"\bauthentication bypass\b|\bauth bypass\b", re.I),
    re.compile(r"\bKASAN\b|\bsyzbot\b", re.I),
    re.compile(r"\binformation leak\b|\binfo(?:rmation)?[\s-]?leak\b", re.I),
    re.compile(r"\bexploit\b|\b0-day\b|\bzero[\s-]?day\b", re.I),
)

SECURITY_PATTERNS = (
    re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    re.compile(r"\bvulnerabilit(?:y|ies)\b", re.I),
    re.compile(r"\bexploits?\b", re.I),
    re.compile(r"\b(?:0-day|zero[\s-]?day)\b", re.I),
    re.compile(r"\bRCE\b|\bremote code execution\b", re.I),
    re.compile(r"\badvisor(?:y|ies)\b", re.I),
    re.compile(r"\b(?:security )?patch(?:es|ed)?\b", re.I),
    re.compile(r"\bsecurity releases?\b", re.I),
    re.compile(r"\bKEV\b|\bknown exploited\b", re.I),
    re.compile(r"\bransomware\b", re.I),
    re.compile(r"\bPoC\b|\bproof[\s-]of[\s-]concept\b", re.I),
    re.compile(r"\bactively exploited\b|\bin the wild\b", re.I),
    re.compile(r"\bhack(?:ed|ing|ers?)?\b", re.I),
    re.compile(r"\bbreach(?:ed|es)?\b", re.I),
    re.compile(r"\bdata leak(?:age|s)?\b|\bleaked data\b", re.I),
    re.compile(r"\bcredential(?:s)? theft\b|\bstolen (?:credentials|passwords)\b", re.I),
    re.compile(r"\bsupply[\s-]chain (?:attack|compromise)\b", re.I),
)

STACK_WATCH: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eks", re.compile(r"\bEKS Auto\b|\bAmazon EKS\b|\bAWS EKS\b|\bEKS\b", re.I)),
    ("bottlerocket", re.compile(r"\bBottlerocket\b", re.I)),
    ("rke2", re.compile(r"\bRKE2\b", re.I)),
    ("k3s", re.compile(r"\bk3s\b", re.I)),
    ("kubernetes", re.compile(r"\bKubernetes\b|\bk8s\b", re.I)),
    ("linux", re.compile(r"\bLinux(?: kernel)?\b|\bkernel\b", re.I)),
    ("rancher", re.compile(r"\bRancher\b", re.I)),
    ("nginx", re.compile(r"\bingress[\s-]?nginx\b|\bnginx ingress\b|\bNGINX Ingress\b|\bnginx\b", re.I)),
    ("traefik", re.compile(r"\bTraefik\b", re.I)),
    ("containerd", re.compile(r"\bcontainerd\b", re.I)),
    ("runc", re.compile(r"\brunc\b", re.I)),
    ("openssl", re.compile(r"\bOpenSSL\b", re.I)),
    ("aks", re.compile(r"\bAzure Kubernetes\b|\bAKS\b", re.I)),
    ("azure", re.compile(r"\bAzure\b", re.I)),
    ("aws", re.compile(r"\bAWS\b|\bAmazon Web Services\b", re.I)),
    ("java", re.compile(r"\bJava\b(?!Script)|\bOpenJDK\b|\bJDK\b|\bJVM\b", re.I)),
    ("php", re.compile(r"\bPHP\b", re.I)),
    ("nodejs", re.compile(r"\bNode\.?js\b|\bNodeJS\b", re.I)),
)

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

URGENT_PATTERNS = (
    re.compile(r"\bcritical\b", re.I),
    re.compile(r"\bactively exploited\b|\bin the wild\b|\bKEV\b", re.I),
    re.compile(r"\bransomware\b", re.I),
    re.compile(r"\bRCE\b|\bremote code execution\b", re.I),
    re.compile(r"\bconfirmed breach\b|\bdata breach\b", re.I),
)


def _text(article: dict[str, Any]) -> str:
    return f"{article.get('title') or ''} {article.get('summary') or ''}"


def _tags(text: str) -> list[str]:
    tags: list[str] = []
    for name, pattern in STACK_WATCH:
        if pattern.search(text) and name not in tags:
            tags.append(name)
    return tags


def _security_hit(text: str) -> bool:
    return any(pattern.search(text) for pattern in SECURITY_PATTERNS)


def _commit_security_hit(text: str) -> bool:
    return any(pattern.search(text) for pattern in COMMIT_SECURITY_PATTERNS)


def _is_commit_source(source: str) -> bool:
    return str(source or "").startswith("commits_")


def _commit_sha(url: str) -> str | None:
    match = re.search(r"/commit/([0-9a-f]{7,40})", url or "", re.I)
    return match.group(1).lower()[:12] if match else None


def _kind(text: str, cve_ids: list[str], *, is_commit: bool = False) -> str:
    if is_commit:
        return "commit"
    if re.search(r"\bransomware\b", text, re.I):
        return "ransomware"
    if re.search(r"\bbreach(?:ed|es)?\b|\bdata leak|\bhack(?:ed|ing)\b", text, re.I) and not cve_ids:
        return "breach"
    if re.search(
        r"\bexploits?\b|\bactively exploited\b|\bin the wild\b|\bPoC\b|\b0-day\b|\bzero[\s-]?day\b",
        text,
        re.I,
    ):
        return "exploit"
    if cve_ids:
        return "cve"
    return "advisory"


def _severity(text: str) -> str:
    if re.search(r"\bcritical\b|\bCVSS\s*(?:v?\d(?:\.\d)?)?\s*(?:score\s*)?(?:10(?:\.0)?|9\.\d)\b", text, re.I):
        return "critical"
    if re.search(r"\bhigh(?:[- ]severity)?\b|\bCVSS\s*(?:v?\d(?:\.\d)?)?\s*(?:score\s*)?(?:[7-8]\.\d)\b", text, re.I):
        return "high"
    if re.search(r"\bmedium(?:[- ]severity)?\b|\bmoderate\b", text, re.I):
        return "medium"
    if re.search(r"\blow(?:[- ]severity)?\b", text, re.I):
        return "low"
    if any(pattern.search(text) for pattern in URGENT_PATTERNS):
        return "high"
    return "unknown"


def _dedupe_key(article: dict[str, Any]) -> str:
    url = (article.get("url") or "").strip()
    if url:
        return hashlib.sha1(url.encode("utf-8")).hexdigest()
    blob = f"{article.get('source')}|{article.get('title')}|{article.get('published')}"
    return hashlib.sha1(blob.encode("utf-8")).hexdigest()


def _slug(title: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", (title or "").lower()).strip("-")
    return cleaned[:80] or "item"


def _primary_tag(tags: list[str]) -> str:
    tagset = set(tags)
    for name in PRIMARY_TAG_ORDER:
        if name in tagset:
            return name
    return tags[0] if tags else "general"


def _campaign(text: str) -> str | None:
    for name, pattern in TOPIC_CAMPAIGNS:
        if pattern.search(text):
            return name
    return None


def _published_day(published: str | None) -> str:
    when = parse_published(published)
    if when is None:
        return "unknown"
    return when.strftime("%Y-%m-%d")


def finding_key_for(
    *,
    text: str,
    tags: list[str],
    cve_ids: list[str],
    published: str | None,
    url: str | None = None,
    is_commit: bool = False,
) -> str:
    """Stable cluster key: CVE > commit sha > named campaign > product+day."""
    if cve_ids:
        return "cve:" + ",".join(sorted(cve_ids)).lower()
    if is_commit:
        sha = _commit_sha(url or "")
        repo = _primary_tag(tags)
        if sha:
            return f"commit:{repo}:{sha}"
        return f"commit:{repo}:{_slug(text)[:40]}"
    campaign = _campaign(text)
    if campaign:
        return f"topic:{campaign}"
    return f"topic:{_primary_tag(tags)}:{_published_day(published)}"


def parse_published(value: str | None) -> datetime | None:
    if not value:
        return None
    raw = str(value).strip()
    try:
        if raw.endswith("Z"):
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def is_recent(
    published: str | None,
    *,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    now: datetime | None = None,
) -> bool:
    """Keep only dated items whose published time is within the age window."""
    when = parse_published(published)
    if when is None:
        return False
    stamp = now or datetime.now(timezone.utc)
    age = stamp - when
    if age < timedelta(hours=-1):
        return False
    return age <= timedelta(hours=max_age_hours)


def classify(
    article: dict[str, Any],
    *,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    if not is_recent(article.get("published"), max_age_hours=max_age_hours, now=now):
        return None
    text = _text(article)
    source = str(article.get("source") or "unknown")
    is_commit = _is_commit_source(source)
    tags = _tags(text)
    for tag in (*COMMIT_SOURCE_TAGS.get(source, ()), *ADVISORY_SOURCE_TAGS.get(source, ())):
        if tag not in tags:
            tags.append(tag)
    distro_release = source in DISTRO_RELEASE_SOURCES
    if is_commit:
        title_only = (article.get("title") or "").strip()
        if re.match(r"^Merge\b", title_only, re.I):
            return None
        if not _commit_security_hit(title_only):
            return None
    else:
        if not _security_hit(text) and not distro_release:
            return None
        cve_preview = list(CVE_RE.finditer(text))
        kind_preview = _kind(text, [m.group(0).upper() for m in cve_preview], is_commit=False)
        # Stack hit, named CVE, or high-signal exploit/breach/KEV language.
        if not tags and kind_preview not in ("cve", "exploit", "ransomware", "breach"):
            if not any(pattern.search(text) for pattern in URGENT_PATTERNS):
                return None
        if source in STACK_GATED_SOURCES and not tags:
            return None
        if not tags:
            tags = ["general"]
    cve_ids = sorted({match.group(0).upper() for match in CVE_RE.finditer(text)})
    kind = _kind(text, cve_ids, is_commit=is_commit)
    severity = _severity(text)
    if is_commit and severity == "unknown":
        severity = "high"
    finding_key = finding_key_for(
        text=text,
        tags=tags,
        cve_ids=cve_ids,
        published=article.get("published"),
        url=article.get("url"),
        is_commit=is_commit,
    )
    title = (article.get("title") or "").strip() or "(untitled)"
    if is_commit and not title.lower().startswith("commit"):
        repo = _primary_tag(tags)
        title = f"[commit:{repo}] {title}"
    elif distro_release and not title.lower().startswith("[release:"):
        repo = _primary_tag(tags)
        title = f"[release:{repo}] {title}"
    return {
        "dedupe_key": _dedupe_key(article),
        "source": source,
        "title": title,
        "url": (article.get("url") or "").strip(),
        "published": article.get("published"),
        "summary": (article.get("summary") or "").strip()[:1200],
        "kind": kind,
        "finding_key": finding_key,
        "cve_ids": ",".join(cve_ids),
        "severity": severity,
        "products": ",".join(tags),
        "urgent": is_commit
        or severity in ("critical", "high")
        or kind in ("exploit", "ransomware", "breach")
        or any(pattern.search(text) for pattern in URGENT_PATTERNS),
    }


def finding_from_item(item: dict[str, Any], updated_at: str) -> dict[str, Any]:
    return {
        "finding_key": item["finding_key"],
        "cve_ids": item.get("cve_ids") or "",
        "severity": item.get("severity") or "unknown",
        "kind": item["kind"],
        "products": item.get("products") or "",
        "title": item["title"],
        "evidence": (item.get("summary") or item["title"])[:500],
        "source_url": item.get("url") or "",
        "status": "urgent" if item.get("urgent") else "active",
        "updated_at": updated_at,
    }


def severity_rank(severity: str | None) -> int:
    return SEVERITY_ORDER.get(str(severity or "unknown").lower(), 0)
