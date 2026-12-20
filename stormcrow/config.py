"""Environment configuration. Secrets come from the process environment only."""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import quote_plus


USER_AGENT = "StormCrow/1.0 (+security-early-warning; research)"

_GNEWS = "https://news.google.com/rss/search?q={q}&hl=en-US&gl=US&ceid=US:en"


def _gnews(query: str) -> str:
    # when:2d keeps Google News closer to initial reports (still gated in classify).
    return _GNEWS.format(q=quote_plus(f"{query} when:2d"))


def _env(*names: str, default: str = "") -> str:
    for name in names:
        raw = os.environ.get(name, "").strip()
        if raw:
            return raw
    return default


# Security desks + focused Google News for stack CVEs / active exploitation.
RSS_FEEDS = (
    ("hacker_news", "https://feeds.feedburner.com/TheHackersNews"),
    ("bleepingcomputer", "https://www.bleepingcomputer.com/feed/"),
    ("cisa_alerts", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("aws_security", "https://aws.amazon.com/security/security-bulletins/rss/feed/"),
    (
        "gnews_stack",
        _gnews(
            '(EKS OR "EKS Auto" OR Bottlerocket OR RKE2 OR k3s OR Kubernetes OR containerd OR runc OR OpenSSL OR '
            '"nginx ingress" OR ingress-nginx OR Traefik OR AKS OR "Azure Kubernetes" OR Rancher) '
            "AND (CVE OR vulnerability OR exploit OR ransomware OR RCE OR KEV OR "
            '"actively exploited" OR "zero-day" OR "0-day")'
        ),
    ),
    (
        "gnews_runtimes",
        _gnews(
            '(Java OR OpenJDK OR PHP OR "Node.js" OR NodeJS) AND '
            '(CVE OR vulnerability OR exploit OR RCE OR "actively exploited" OR '
            '"zero-day" OR KEV OR advisory OR patch)'
        ),
    ),
    (
        "gnews_cloud",
        _gnews(
            "(AWS OR Azure) AND (CVE OR vulnerability OR exploit OR ransomware OR breach OR "
            '"actively exploited" OR "zero-day" OR KEV OR RCE)'
        ),
    ),
    (
        "gnews_nginx_traefik",
        _gnews(
            '(nginx OR "nginx ingress" OR Traefik) AND '
            '(CVE OR vulnerability OR exploit OR RCE OR "actively exploited" OR advisory)'
        ),
    ),
    (
        "gnews_kev",
        _gnews(
            '(KEV OR "known exploited" OR "actively exploited" OR "in the wild") AND '
            "(CVE OR vulnerability OR RCE OR zero-day OR 0-day)"
        ),
    ),
    # High volume. Kept only when the post names a watched stack (see STACK_GATED_SOURCES).
    ("oss_security", "https://seclists.org/rss/oss-sec.rss"),
    ("cve_now", "https://cve.now/feed"),
)

# Mailing lists and aggregate CVE feeds that mix every upstream project.
# Drop posts that do not name our stack.
STACK_GATED_SOURCES = frozenset({"oss_security", "cve_now"})

# Vendor CVE / security-announce feeds. These publish when the embargo lifts,
# ahead of news reprints. GitHub security-advisories JSON is used where the
# project has no Atom feed (GitHub returns 406 for advisories.atom).
ADVISORY_FEEDS = (
    (
        "k8s_cve",
        "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/feed.xml",
    ),
    ("linux_cve", "https://lore.kernel.org/linux-cve-announce/new.atom"),
    ("node_security", "https://nodejs.org/en/feed/vulnerability.xml"),
    ("php_news", "https://www.php.net/feed.atom"),
    ("openjdk_advisories", "https://openjdk.org/groups/vulnerability/advisories/"),
    (
        "ghsa_traefik",
        "https://api.github.com/repos/traefik/traefik/security-advisories?per_page=20&state=published",
    ),
    (
        "ghsa_nginx_ingress",
        "https://api.github.com/repos/kubernetes/ingress-nginx/security-advisories?per_page=20&state=published",
    ),
    (
        "ghsa_php",
        "https://api.github.com/repos/php/php-src/security-advisories?per_page=20&state=published",
    ),
    (
        "ghsa_k3s",
        "https://api.github.com/repos/k3s-io/k3s/security-advisories?per_page=20&state=published",
    ),
    (
        "ghsa_rancher",
        "https://api.github.com/repos/rancher/rancher/security-advisories?per_page=20&state=published",
    ),
    (
        "ghsa_rke2",
        "https://api.github.com/repos/rancher/rke2/security-advisories?per_page=20&state=published",
    ),
    (
        "ghsa_bottlerocket",
        "https://api.github.com/repos/bottlerocket-os/bottlerocket/security-advisories?per_page=20&state=published",
    ),
)

# Release notes. nginx/kubernetes are kept only when the notes name a CVE or
# vulnerability. RKE2, k3s, and Rancher releases are the distro build you upgrade to.
RELEASE_FEEDS = (
    ("rel_nginx", "https://github.com/nginx/nginx/releases.atom"),
    ("rel_kubernetes", "https://github.com/kubernetes/kubernetes/releases.atom"),
    ("rel_traefik", "https://github.com/traefik/traefik/releases.atom"),
    ("rel_nodejs", "https://github.com/nodejs/node/releases.atom"),
    ("rel_php", "https://github.com/php/php-src/releases.atom"),
    ("rel_rke2", "https://github.com/rancher/rke2/releases.atom"),
    ("rel_k3s", "https://github.com/k3s-io/k3s/releases.atom"),
    ("rel_rancher", "https://github.com/rancher/rancher/releases.atom"),
    ("rel_bottlerocket", "https://github.com/bottlerocket-os/bottlerocket/releases.atom"),
    ("rel_eks_distro", "https://github.com/aws/eks-distro/releases.atom"),
    ("rel_aks", "https://github.com/Azure/AKS/releases.atom"),
)

# Distro releases are the upgrade artifact even when the notes omit the CVE id.
DISTRO_RELEASE_SOURCES = frozenset({"rel_rke2", "rel_k3s", "rel_rancher", "rel_bottlerocket"})

ADVISORY_SOURCE_TAGS = {
    "k8s_cve": ("kubernetes",),
    "linux_cve": ("linux",),
    "node_security": ("nodejs",),
    "php_news": ("php",),
    "openjdk_advisories": ("java",),
    "ghsa_traefik": ("traefik",),
    "ghsa_nginx_ingress": ("nginx",),
    "ghsa_php": ("php",),
    "ghsa_k3s": ("k3s",),
    "ghsa_rancher": ("rancher",),
    "ghsa_rke2": ("rke2",),
    "rel_nginx": ("nginx",),
    "rel_kubernetes": ("kubernetes",),
    "rel_traefik": ("traefik",),
    "rel_nodejs": ("nodejs",),
    "rel_php": ("php",),
    "rel_rke2": ("rke2",),
    "rel_k3s": ("k3s",),
    "rel_rancher": ("rancher",),
    "ghsa_bottlerocket": ("bottlerocket",),
    "rel_bottlerocket": ("bottlerocket",),
    "rel_eks_distro": ("eks",),
    "rel_aks": ("aks",),
}

# Public GitHub commit Atom feeds — security-message filtered in classify for lead time.
COMMIT_FEEDS = (
    ("commits_linux", "https://github.com/torvalds/linux/commits/master.atom"),
    ("commits_nginx", "https://github.com/nginx/nginx/commits/master.atom"),
    ("commits_ingress_nginx", "https://github.com/kubernetes/ingress-nginx/commits/main.atom"),
    ("commits_traefik", "https://github.com/traefik/traefik/commits/master.atom"),
    ("commits_rke2", "https://github.com/rancher/rke2/commits/master.atom"),
    ("commits_k3s", "https://github.com/k3s-io/k3s/commits/main.atom"),
    ("commits_rancher", "https://github.com/rancher/rancher/commits/main.atom"),
    ("commits_nodejs", "https://github.com/nodejs/node/commits/main.atom"),
    ("commits_php", "https://github.com/php/php-src/commits/master.atom"),
    ("commits_openjdk", "https://github.com/openjdk/jdk/commits/master.atom"),
    ("commits_kubernetes", "https://github.com/kubernetes/kubernetes/commits/master.atom"),
    ("commits_containerd", "https://github.com/containerd/containerd/commits/main.atom"),
    ("commits_runc", "https://github.com/opencontainers/runc/commits/main.atom"),
    ("commits_openssl", "https://github.com/openssl/openssl/commits/master.atom"),
    ("commits_bottlerocket", "https://github.com/bottlerocket-os/bottlerocket/commits/develop.atom"),
)

COMMIT_SOURCE_TAGS = {
    "commits_linux": ("linux",),
    "commits_nginx": ("nginx",),
    "commits_ingress_nginx": ("nginx",),
    "commits_traefik": ("traefik",),
    "commits_rke2": ("rke2",),
    "commits_k3s": ("k3s",),
    "commits_rancher": ("rancher", "rke2"),
    "commits_nodejs": ("nodejs",),
    "commits_php": ("php",),
    "commits_openjdk": ("java",),
    "commits_kubernetes": ("kubernetes",),
    "commits_containerd": ("containerd",),
    "commits_runc": ("runc",),
    "commits_openssl": ("openssl",),
    "commits_bottlerocket": ("bottlerocket",),
}


def all_feeds() -> tuple[tuple[str, str], ...]:
    return RSS_FEEDS + ADVISORY_FEEDS + RELEASE_FEEDS + COMMIT_FEEDS


def _int(*names: str, default: int) -> int:
    raw = _env(*names)
    if not raw:
        return default
    return int(raw)


def _float(*names: str, default: float) -> float:
    raw = _env(*names)
    if not raw:
        return default
    return float(raw)


@dataclass(frozen=True)
class Config:
    db_path: str
    bind: str
    port: int
    cycle_sleep_s: float
    feed_interval_s: float
    backoff_s: float
    rate_limit_s: float
    discord_min_gap_s: float
    max_age_hours: float
    history_days: int
    verify_window_hours: float
    api_token: str
    llm_url: str
    llm_api_key: str
    llm_model: str
    llm_timeout_s: float


def load_config() -> Config:
    # Soft-fail LLM: heuristic always runs; Cursor Cloud Agents when CURSOR_API_KEY is set.
    llm_key = _env("STORMCROW_LLM_API_KEY", "NEWSFLASH_LLM_API_KEY", "CURSOR_API_KEY")
    return Config(
        db_path=_env("STORMCROW_DB", "NEWSFLASH_DB", default="/data/stormcrow.db"),
        bind=_env("STORMCROW_BIND", "NEWSFLASH_BIND", default="0.0.0.0"),
        port=_int("STORMCROW_PORT", "NEWSFLASH_PORT", default=8080),
        cycle_sleep_s=_float("STORMCROW_CYCLE_SLEEP", "NEWSFLASH_CYCLE_SLEEP", default=20),
        feed_interval_s=_float("STORMCROW_FEED_INTERVAL", "NEWSFLASH_FEED_INTERVAL", default=120),
        backoff_s=_float("STORMCROW_ERROR_BACKOFF", "NEWSFLASH_ERROR_BACKOFF", default=300),
        rate_limit_s=_float("STORMCROW_RATE_LIMIT_BACKOFF", "NEWSFLASH_RATE_LIMIT_BACKOFF", default=900),
        discord_min_gap_s=_float("STORMCROW_DISCORD_GAP", "NEWSFLASH_DISCORD_GAP", default=45),
        max_age_hours=_float("STORMCROW_MAX_AGE_HOURS", "NEWSFLASH_MAX_AGE_HOURS", default=48),
        history_days=_int("STORMCROW_HISTORY_DAYS", default=365),
        # How long a commit-pattern advisory can wait for a CVE/exploit before counting as miss.
        verify_window_hours=_float("STORMCROW_VERIFY_WINDOW_HOURS", default=336),
        # When set, /v1/* requires Authorization: Bearer <token> (HTML board + /health stay open).
        api_token=_env("STORMCROW_API_TOKEN"),
        llm_url=_env(
            "STORMCROW_LLM_URL",
            "NEWSFLASH_LLM_URL",
            default="https://api.cursor.com/v1/agents",
        ),
        llm_api_key=llm_key,
        llm_model=_env("STORMCROW_LLM_MODEL", "NEWSFLASH_LLM_MODEL"),
        llm_timeout_s=_float("STORMCROW_LLM_TIMEOUT", "NEWSFLASH_LLM_TIMEOUT", default=180),
    )
