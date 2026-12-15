"""rulewright intel server: public threat context plus an index of this repo's own detections.

Tools
  lookup_technique     one ATT&CK technique: tactics, platforms, data sources, detection notes, URL
  search_techniques    find ATT&CK techniques by keyword
  kev_recent           recent CISA Known Exploited Vulnerabilities, optionally filtered by keyword
  list_rules           every Sigma rule in rules/: status, level, techniques, whether it has a test case
  rules_for_technique  which rules cover a technique (or its parent), and whether any is enabled

Trust boundary
  This process holds no credentials at all. It reads two public feeds over HTTPS - MITRE's ATT&CK STIX
  bundle and CISA's KEV catalog - caches them on disk, and reads the rules/ and tests/ folders of this
  repository. It cannot reach the SIEM, cannot write to the repository and cannot run anything.
  Everything it returns is public or already in git.

Run
  uv run servers/intel_server.py              # stdio transport, for an MCP client
  (first call downloads the ATT&CK bundle, about 45 MB, once; it is refreshed weekly)
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import httpx
import yaml
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

logging.getLogger("httpx").setLevel(logging.WARNING)

REPO = Path(__file__).resolve().parents[1]
RULES_DIR = REPO / "rules"
CASES_DIR = REPO / "tests" / "cases"
CACHE_DIR = Path(os.environ.get("RULEWRIGHT_CACHE") or Path.home() / ".cache" / "rulewright")

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ATTACK_MAX_AGE = 7 * 24 * 3600
KEV_MAX_AGE = 24 * 3600

TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
MAX_RESULTS = 50

server = MCPServer(
    name="rulewright-intel",
    instructions=(
        "Public threat context for writing detections: ATT&CK technique details, recent CISA KEV entries, "
        "and the index of Sigma rules already in this repository. No credentials, read-only. Use "
        "rules_for_technique before drafting a rule so you extend coverage instead of duplicating it."
    ),
)

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
LOCAL_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)


# ----------------------------------------------------------------------------- cached public feeds

def _cached_json(name: str, url: str, max_age: int) -> Any:
    """Download `url` to the cache dir unless a fresh copy exists; return the parsed JSON."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path = CACHE_DIR / name
    if path.exists() and time.time() - path.stat().st_mtime < max_age:
        return json.loads(path.read_text(encoding="utf-8"))
    try:
        with httpx.Client(timeout=120.0, follow_redirects=True) as http:
            r = http.get(url)
        r.raise_for_status()
    except httpx.HTTPError as e:
        if path.exists():   # stale is better than nothing
            return json.loads(path.read_text(encoding="utf-8"))
        raise ToolError(f"Could not download {url}: {type(e).__name__}: {e}") from e
    path.write_bytes(r.content)
    return r.json()


_ATTACK: dict[str, Any] | None = None


def _attack() -> dict[str, Any]:
    """ATT&CK enterprise techniques keyed by external id (T1021.002), each carrying the detection
    strategies and analytics that ATT&CK v18+ attaches to it (with their log sources)."""
    global _ATTACK
    if _ATTACK is not None:
        return _ATTACK
    bundle = _cached_json("enterprise-attack.json", ATTACK_URL, ATTACK_MAX_AGE)
    objs = [o for o in bundle.get("objects", []) if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by_id = {o["id"]: o for o in objs}

    def analytic(aid: str) -> dict[str, Any] | None:
        a = by_id.get(aid)
        if not a:
            return None
        return {
            "name": a.get("name"),
            "platforms": a.get("x_mitre_platforms", []),
            "log_sources": [{"name": ls.get("name"), "channel": ls.get("channel"),
                             "data_component": (by_id.get(ls.get("x_mitre_data_component_ref"), {}) or {}).get("name")}
                            for ls in a.get("x_mitre_log_source_references", [])],
            "tunable": [m.get("field") for m in a.get("x_mitre_mutable_elements", []) if m.get("field")],
            "description": _excerpt(a.get("description", ""), 400),
        }

    strategies_for: dict[str, list[dict[str, Any]]] = {}
    for r in objs:
        if r.get("type") == "relationship" and r.get("relationship_type") == "detects":
            s_obj = by_id.get(r.get("source_ref"), {})
            if s_obj.get("type") != "x-mitre-detection-strategy":
                continue
            strategies_for.setdefault(r["target_ref"], []).append({
                "name": s_obj.get("name"),
                "analytics": [x for x in (analytic(a) for a in s_obj.get("x_mitre_analytic_refs", [])) if x],
            })

    techniques: dict[str, dict[str, Any]] = {}
    for obj in objs:
        if obj.get("type") != "attack-pattern":
            continue
        ext = next((e for e in obj.get("external_references", []) if e.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        tid = ext["external_id"]
        strategies = strategies_for.get(obj["id"], [])
        components = sorted({ls["data_component"] for st in strategies for a in st["analytics"]
                             for ls in a["log_sources"] if ls.get("data_component")})
        techniques[tid] = {
            "id": tid,
            "name": obj.get("name"),
            "url": ext.get("url"),
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
            "parent": tid.split(".")[0] if "." in tid else None,
            "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": obj.get("x_mitre_platforms", []),
            "data_components": components,
            "description": obj.get("description", ""),
            "detection_strategies": strategies,
        }
    _ATTACK = techniques
    return techniques


def _excerpt(text: str, limit: int = 700) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "").strip()
    text = re.sub(r"\s+", " ", text)
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + " …"


def _check_tid(technique_id: str) -> str:
    tid = technique_id.strip().upper()
    if not TECHNIQUE_ID.match(tid):
        raise ToolError("technique_id must look like T1021 or T1021.002")
    return tid


# ----------------------------------------------------------------------------- repo rule index

def _rule_index() -> list[dict[str, Any]]:
    rows = []
    for path in sorted(RULES_DIR.rglob("*.yml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as e:
            rows.append({"path": path.relative_to(REPO).as_posix(), "error": f"YAML error: {e}"})
            continue
        tags = [str(t) for t in doc.get("tags", [])]
        techniques = sorted({t.split(".", 1)[1].upper() for t in tags if re.match(r"^attack\.t\d{4}", t, re.I)})
        tactics = sorted({t.split(".", 1)[1] for t in tags if t.startswith("attack.") and not re.match(r"^attack\.t\d{4}", t, re.I)})
        case = CASES_DIR / f"{path.stem}.yml"
        fixtures: list[str] = []
        if case.exists():
            try:
                cdoc = yaml.safe_load(case.read_text(encoding="utf-8")) or {}
                fixtures = [f.get("file", "?") for f in cdoc.get("fixtures", [])]
            except yaml.YAMLError:
                pass
        status = str(doc.get("status", "experimental")).lower()
        rows.append({
            "path": path.relative_to(REPO).as_posix(),
            "title": doc.get("title"),
            "id": doc.get("id"),
            "status": status,
            "deployed_enabled": status in ("test", "stable"),   # mirrors pipelines/deploy.py
            "level": doc.get("level"),
            "techniques": techniques,
            "tactics": tactics,
            "logsource": doc.get("logsource", {}),
            "has_case": case.exists(),
            "fixtures": fixtures,
        })
    return rows


# ----------------------------------------------------------------------------- tools

@server.tool(annotations=READ_ONLY)
def lookup_technique(technique_id: str) -> dict[str, Any]:
    """Details of one MITRE ATT&CK enterprise technique or sub-technique from the official STIX data:
    name, tactics, platforms, the data components ATT&CK says detect it, and ATT&CK's own detection
    strategies and analytics - each analytic names its log sources (for example WinEventLog:Sysmon
    EventCode=1), which tells you what telemetry a rule needs.

    Args:
      technique_id: e.g. "T1021" or "T1021.002".
    """
    tid = _check_tid(technique_id)
    t = _attack().get(tid)
    if not t:
        raise ToolError(f"{tid} is not an active enterprise technique in the current ATT&CK data.")
    parent = _attack().get(t["parent"]) if t["parent"] else None
    return {
        **{k: t[k] for k in ("id", "name", "url", "is_subtechnique", "tactics", "platforms", "data_components")},
        "parent": {"id": parent["id"], "name": parent["name"]} if parent else None,
        "description": _excerpt(t["description"]),
        "detection_strategies": t["detection_strategies"],
        "sigma_tag": f"attack.{tid.lower()}",
    }


@server.tool(annotations=READ_ONLY)
def search_techniques(query: str, limit: int = 10) -> dict[str, Any]:
    """Find ATT&CK enterprise techniques whose name or id contains the query (case-insensitive).

    Args:
      query: e.g. "admin share", "scheduled task", "T1059".
      limit: results to return (1..50).
    """
    if not 1 <= limit <= MAX_RESULTS:
        raise ToolError(f"limit must be between 1 and {MAX_RESULTS}.")
    q = query.strip().lower()
    if len(q) < 2:
        raise ToolError("query must be at least two characters.")
    hits = [t for t in _attack().values() if q in t["name"].lower() or q in t["id"].lower()]
    hits.sort(key=lambda t: (not t["name"].lower().startswith(q), t["id"]))
    return {
        "query": query,
        "matched": len(hits),
        "techniques": [{"id": t["id"], "name": t["name"], "tactics": t["tactics"], "platforms": t["platforms"]}
                       for t in hits[:limit]],
    }


@server.tool(annotations=READ_ONLY)
def kev_recent(days: int = 30, keyword: str | None = None, limit: int = 25) -> dict[str, Any]:
    """Entries added to CISA's Known Exploited Vulnerabilities catalog in the last N days, newest
    first, optionally filtered by a keyword in vendor, product, vulnerability name or description.

    Args:
      days: look back this many days (1..3650).
      keyword: optional, e.g. "Windows", "Fortinet", "SMB".
      limit: entries to return (1..50).
    """
    if not 1 <= days <= 3650:
        raise ToolError("days must be between 1 and 3650.")
    if not 1 <= limit <= MAX_RESULTS:
        raise ToolError(f"limit must be between 1 and {MAX_RESULTS}.")
    catalog = _cached_json("kev.json", KEV_URL, KEV_MAX_AGE)
    cutoff = (date.today() - timedelta(days=days)).isoformat()
    kw = (keyword or "").strip().lower()
    rows = []
    for v in catalog.get("vulnerabilities", []):
        if v.get("dateAdded", "") < cutoff:
            continue
        hay = " ".join(str(v.get(k, "")) for k in ("vendorProject", "product", "vulnerabilityName", "shortDescription")).lower()
        if kw and kw not in hay:
            continue
        rows.append({
            "cve": v.get("cveID"),
            "vendor": v.get("vendorProject"),
            "product": v.get("product"),
            "name": v.get("vulnerabilityName"),
            "date_added": v.get("dateAdded"),
            "due_date": v.get("dueDate"),
            "ransomware_use": v.get("knownRansomwareCampaignUse"),
            "summary": _excerpt(v.get("shortDescription", ""), 300),
            "cwes": v.get("cwes", []),
        })
    rows.sort(key=lambda r: r["date_added"], reverse=True)
    return {
        "catalog_version": catalog.get("catalogVersion"),
        "catalog_date": catalog.get("dateReleased"),
        "days": days,
        "keyword": keyword,
        "matched": len(rows),
        "entries": rows[:limit],
    }


@server.tool(annotations=LOCAL_ONLY)
def list_rules() -> dict[str, Any]:
    """Index of every Sigma rule in this repository: path, title, status (and whether that status
    deploys enabled), level, ATT&CK techniques and tactics from its tags, and whether it has a test
    case and fixtures. Read this before drafting, so a new rule extends coverage rather than repeating it.
    """
    rules = _rule_index()
    covered = sorted({t for r in rules for t in r.get("techniques", [])})
    return {"count": len(rules), "techniques_covered": covered, "rules": rules}


@server.tool(annotations=READ_ONLY)
def rules_for_technique(technique_id: str) -> dict[str, Any]:
    """Which rules in this repository cover an ATT&CK technique - exact matches on the technique
    tag, plus rules tagged with its parent technique or any of its sub-techniques - and whether any
    of them is deployed enabled.

    Args:
      technique_id: e.g. "T1021.002".
    """
    tid = _check_tid(technique_id)
    t = _attack().get(tid)
    parent = tid.split(".")[0]
    exact, related = [], []
    for r in _rule_index():
        techs = r.get("techniques", [])
        if tid in techs:
            exact.append(r)
        elif any(x == parent or x.startswith(parent + ".") for x in techs):
            related.append(r)
    return {
        "technique": {"id": tid, "name": t["name"] if t else None, "tactics": t["tactics"] if t else None},
        "covered": bool(exact),
        "enabled_coverage": any(r["deployed_enabled"] for r in exact),
        "exact": [{k: r[k] for k in ("path", "title", "status", "deployed_enabled", "level")} for r in exact],
        "related": [{k: r[k] for k in ("path", "title", "status", "techniques")} for r in related],
    }


if __name__ == "__main__":
    server.run()  # stdio
