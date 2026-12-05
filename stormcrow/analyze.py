"""Cluster suspicious commits and optionally ask Cursor for patch-readiness advice.

Defensive only: emerging pattern detection + mitigation readiness.
Never requests exploit steps or PoCs.
Uses CURSOR_API_KEY via Cloud Agents API (no-repo prompt + poll run result).
"""

from __future__ import annotations

import base64
import json
import re
import time
from collections import defaultdict
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .config import Config
from .discord import notify
from .store import Store, iso_z, utc_now

COLOR_PATTERN = 0x6B3FA0

SYSTEM_PROMPT = """You are a defensive security analyst helping operators get ahead of patches.
Given recent upstream security-related commits for one product, assess whether they form an
emerging flaw or exploit pattern worth preparing for.

Rules:
- Be concrete and concise.
- Focus on patch urgency and defensive mitigations (config, network controls, WAF, isolating
  exposure, accelerating upgrades).
- Do NOT provide exploit steps, payloads, PoCs, or weaponization guidance.
- If evidence is thin, say so and keep urgency low.
- Do not use tools or edit files. Reply with ONLY a JSON object (no markdown fences).

Return ONLY JSON with keys:
pattern (bool),
surface (string),
urgency (low|medium|high|critical),
summary (string, <= 280 chars),
mitigations (array of up to 4 short defensive strings),
signals (array of up to 4 short strings naming what in the commits raised concern).
"""

_TERMINAL = frozenset({"FINISHED", "ERROR", "CANCELLED", "EXPIRED"})


def _commit_findings(store: Store) -> list[dict[str, Any]]:
    return [row for row in store.findings() if row.get("kind") == "commit"]


def cluster_commits(findings: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    clusters: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in findings:
        products = [part.strip().lower() for part in str(row.get("products") or "").split(",") if part.strip()]
        tag = products[0] if products else "misc"
        clusters[tag].append(row)
    return dict(clusters)


_URGENCY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def heuristic_assessment(tag: str, rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Always-on pattern scout when LLM is unavailable or as a first pass."""
    if not rows:
        return None
    blob = " ".join(f"{r.get('title')} {r.get('evidence')}" for r in rows).lower()
    signals: list[str] = []
    score = 0
    if len(rows) >= 2:
        score += 2
        signals.append(f"{len(rows)} security commits on {tag} within the watch window")
    if re.search(r"cve-\d{4}-\d+", blob):
        score += 2
        signals.append("CVE id referenced in commit subjects")
    # Spaced/hyphenated variants — commit subjects often say "use after free", not UAF.
    if re.search(
        r"\brce\b|remote code|authentication bypass|auth bypass|"
        r"use[\s_-]+after[\s_-]+free|\buaf\b|"
        r"(?:heap|stack|buffer|byte|integer)?\s*overflow|"
        r"out[\s_-]+of[\s_-]+bounds|\boob\b|"
        r"double[\s_-]+free|null[\s_-]+pointer|null deref|"
        r"privilege(?:s)? escalation|priv(?:ilege)?[\s_-]?esc",
        blob,
    ):
        score += 2
        signals.append("High-impact flaw language (RCE/UAF/overflow/auth bypass)")
    if re.search(r"syzbot|kasan|exploited|in the wild|0-day|zero[\s-]?day", blob):
        score += 2
        signals.append("Active research / exploitation keywords")
    if score < 2:
        return None
    if score >= 5:
        urgency = "critical"
    elif score >= 4:
        urgency = "high"
    elif score >= 3:
        urgency = "medium"
    else:
        urgency = "medium"  # single high-signal commit is still worth a heads-up
    mitigations = [
        f"Inventory internet-facing {tag} and prioritize patch windows",
        f"Watch vendor/security advisories for {tag} over the next 24–48h",
        "Tighten exposure (auth, network ACLs, WAF) on affected surfaces until patched",
    ]
    return {
        "pattern": True,
        "surface": tag,
        "urgency": urgency,
        "summary": (
            f"Possible emerging {tag} issue: {len(rows)} security-tagged upstream commit(s) "
            f"in the last watch window."
        ),
        "mitigations": mitigations,
        "signals": signals[:4],
        "source": "heuristic",
    }


def _pick_assessment(
    heuristic: dict[str, Any] | None,
    llm: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Prefer LLM enrichment, but never drop a stronger heuristic heads-up."""
    if llm is None:
        return heuristic
    if heuristic is None:
        return llm
    llm_rank = _URGENCY_RANK.get(str(llm.get("urgency") or "low"), 0)
    heu_rank = _URGENCY_RANK.get(str(heuristic.get("urgency") or "low"), 0)
    llm_weak = (not llm.get("pattern")) or llm_rank < heu_rank
    if llm_weak:
        # Keep heuristic alert; attach LLM notes when present.
        merged = dict(heuristic)
        if llm.get("summary"):
            merged["summary"] = f"{heuristic.get('summary')} | llm: {llm.get('summary')}"[:500]
        if llm.get("mitigations"):
            merged["mitigations"] = list(dict.fromkeys(
                list(heuristic.get("mitigations") or []) + list(llm.get("mitigations") or [])
            ))[:4]
        merged["source"] = "heuristic+llm"
        return merged
    return llm


def _llm_available(cfg: Config) -> bool:
    return bool(cfg.llm_api_key and cfg.llm_url)


def _auth_header(api_key: str) -> str:
    token = base64.b64encode(f"{api_key}:".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def _http_json(
    method: str,
    url: str,
    api_key: str,
    *,
    payload: dict[str, Any] | None = None,
    timeout: float = 60,
) -> dict[str, Any] | None:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {
        "Authorization": _auth_header(api_key),
        "User-Agent": "StormCrow/1.0",
        "Accept": "application/json",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
    except HTTPError as err:
        detail = ""
        try:
            detail = err.read().decode("utf-8", errors="replace")[:240]
        except Exception:
            pass
        print(f"[stormcrow] cursor api {method} {err.code}: {detail}", flush=True)
        return None
    except (URLError, TimeoutError, OSError) as err:
        print(f"[stormcrow] cursor api error: {type(err).__name__}: {err}", flush=True)
        return None
    if not raw.strip():
        return {}
    try:
        body = json.loads(raw)
    except json.JSONDecodeError:
        print("[stormcrow] cursor api: non-json response", flush=True)
        return None
    if not isinstance(body, dict):
        return None
    return body


def _archive_agent(cfg: Config, agent_id: str) -> None:
    if not agent_id:
        return
    base = cfg.llm_url.rstrip("/")
    _http_json("POST", f"{base}/{agent_id}/archive", cfg.llm_api_key, timeout=30)


def _parse_assessment_json(text: str, tag: str) -> dict[str, Any] | None:
    text = str(text or "").strip()
    if not text:
        return None
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    # Prefer first {...} block if the model added prose.
    match = re.search(r"\{[\s\S]*\}", text)
    if match:
        text = match.group(0)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    urgency = str(parsed.get("urgency") or "low").lower()
    if urgency not in ("low", "medium", "high", "critical"):
        urgency = "medium"
    mitigations = parsed.get("mitigations") or []
    if not isinstance(mitigations, list):
        mitigations = [str(mitigations)]
    signals = parsed.get("signals") or []
    if not isinstance(signals, list):
        signals = [str(signals)]
    return {
        "pattern": bool(parsed.get("pattern")),
        "surface": str(parsed.get("surface") or tag),
        "urgency": urgency,
        "summary": str(parsed.get("summary") or "")[:500],
        "mitigations": [str(item)[:200] for item in mitigations][:4],
        "signals": [str(item)[:160] for item in signals][:4],
        "source": "llm",
    }


def llm_assessment(tag: str, rows: list[dict[str, Any]], cfg: Config) -> dict[str, Any] | None:
    """Create a no-repo Cursor Cloud Agent, poll the run, parse JSON from result."""
    if not _llm_available(cfg):
        return None
    commits = []
    for row in rows[:8]:
        commits.append(
            {
                "title": row.get("title"),
                "url": row.get("source_url"),
                "cves": row.get("cve_ids"),
                "evidence": (row.get("evidence") or "")[:400],
            }
        )
    user_prompt = json.dumps({"product": tag, "commits": commits}, indent=2)
    prompt_text = (
        f"{SYSTEM_PROMPT}\n\nInput:\n{user_prompt}\n\n"
        "Reply with ONLY the JSON object described above."
    )
    create_body: dict[str, Any] = {
        "prompt": {"text": prompt_text},
        "name": f"stormcrow-{tag}"[:100],
    }
    if cfg.llm_model:
        create_body["model"] = {"id": cfg.llm_model}

    created = _http_json("POST", cfg.llm_url, cfg.llm_api_key, payload=create_body, timeout=60)
    if not created:
        return None
    agent = created.get("agent") if isinstance(created.get("agent"), dict) else {}
    run = created.get("run") if isinstance(created.get("run"), dict) else {}
    agent_id = str(agent.get("id") or "")
    run_id = str(run.get("id") or agent.get("latestRunId") or "")
    if not agent_id or not run_id:
        print("[stormcrow] cursor api: missing agent/run id", flush=True)
        return None

    base = cfg.llm_url.rstrip("/")
    result_text = ""
    try:
        deadline = time.monotonic() + max(30.0, cfg.llm_timeout_s)
        while time.monotonic() < deadline:
            run_body = _http_json(
                "GET",
                f"{base}/{agent_id}/runs/{run_id}",
                cfg.llm_api_key,
                timeout=30,
            )
            if not run_body:
                time.sleep(5)
                continue
            status = str(run_body.get("status") or "").upper()
            if status in _TERMINAL:
                if status != "FINISHED":
                    print(f"[stormcrow] cursor run {status}", flush=True)
                    return None
                result_text = str(run_body.get("result") or "")
                break
            time.sleep(5)
        else:
            print("[stormcrow] cursor run timed out", flush=True)
            return None
    finally:
        _archive_agent(cfg, agent_id)

    return _parse_assessment_json(result_text, tag)


def _fingerprint(tag: str, rows: list[dict[str, Any]]) -> str:
    keys = sorted(str(row.get("finding_key") or "") for row in rows)
    return f"analysis|{tag}|{'+'.join(keys)}"


def _discord_analysis(store: Store, analysis: dict[str, Any]) -> None:
    urgency = analysis["urgency"]
    title = f"Pattern watch ({urgency}): {analysis['surface']}"
    body = analysis.get("summary") or ""
    signals = analysis.get("signals") or []
    mitigations = analysis.get("mitigations") or []
    if signals:
        body += "\n\nSignals:\n- " + "\n- ".join(signals)
    if mitigations:
        body += "\n\nGet ahead:\n- " + "\n- ".join(mitigations)
    body += f"\n\n_source: {analysis.get('source')}_"
    store.add_alert("pattern", title, body, None)
    notify(title, body, "StormCrow", COLOR_PATTERN)
    time.sleep(1.2)


def analyze_commit_patterns(store: Store, cfg: Config, *, force_tag: str | None = None) -> int:
    """Cluster commit findings and emit pattern advisories. Returns analyses posted."""
    commits = _commit_findings(store)
    clusters = cluster_commits(commits)
    posted = 0
    for tag, rows in clusters.items():
        if force_tag and tag != force_tag:
            continue
        if len(rows) < 1:
            continue
        # Need a burst, or a single high-signal commit, before bothering Discord/LLM.
        heuristic = heuristic_assessment(tag, rows)
        if heuristic is None and len(rows) < 2:
            continue
        fingerprint = _fingerprint(tag, rows)
        if store.discord_seen(fingerprint):
            continue
        llm = llm_assessment(tag, rows, cfg) if _llm_available(cfg) else None
        assessment = _pick_assessment(heuristic, llm)
        if assessment is None:
            continue
        if not assessment.get("pattern") and assessment.get("urgency") in ("low",):
            continue
        record = {
            "analysis_key": fingerprint,
            "surface": assessment["surface"],
            "tag": tag,
            "urgency": assessment["urgency"],
            "summary": assessment["summary"],
            "mitigations": json.dumps(assessment.get("mitigations") or []),
            "signals": json.dumps(assessment.get("signals") or []),
            "source": assessment.get("source") or "heuristic",
            "commit_keys": ",".join(sorted(str(r.get("finding_key") or "") for r in rows)),
            "created_at": iso_z(utc_now()),
        }
        store.upsert_analysis(record)
        _discord_analysis(store, assessment)
        store.mark_discord(fingerprint)
        posted += 1
    return posted
