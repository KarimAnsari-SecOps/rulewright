"""rulewright SIEM server: a read-only MCP window onto the lab's telemetry.

Tools
  search_events   run a Lucene query over logs-* and get compact, projected events
  get_fields      field names and types from the production mapping snapshots in tests/mappings/
  convert_rule    parse + validate a Sigma rule and show the Lucene query it becomes
  preview_rule    convert a Sigma rule and run it against live telemetry: counts, top hosts/users, samples
  export_fixture  write matching events to tests/fixtures/<name>.json in the replay's format

Trust boundary
  This process holds one credential: an Elasticsearch API key with `read` on logs-*. It cannot
  write to the SIEM, cannot deploy rules and cannot run anything on the range. The only writes it
  makes are fixture files under tests/fixtures/. Credentials come from the environment of the
  server process (ES_URL, ES_API_KEY, optional ES_CA_CERT) and are never returned to the client.

Run
  uv run servers/siem_server.py              # stdio transport, for an MCP client
  uv run mcp dev servers/siem_server.py      # MCP Inspector
"""
from __future__ import annotations

import json
import logging
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.validation import SigmaValidator
from sigma.validators.core import validators as core_validators

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pipelines"))
from redact import redact_events          # noqa: E402
from sigma_backend import make_backend    # noqa: E402

logging.getLogger("httpx").setLevel(logging.WARNING)   # stderr stays quiet; stdout is the MCP channel

REPO = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO / "tests" / "fixtures"
MAPPINGS_DIR = REPO / "tests" / "mappings"
RULES_DIR = REPO / "rules"

INDEX = "logs-*"
MAX_MINUTES = 60 * 24 * 30          # 30 days
MAX_SIZE = 100                      # events per search_events / preview sample
MAX_EXPORT = 200                    # events per fixture
MAX_FIELDS = 200                    # rows per get_fields answer
DATASETS = ("windows.sysmon_operational", "system.security", "aws.cloudtrail")
FIXTURE_NAME = re.compile(r"^(attack|benign)_[a-z0-9_]{3,60}$")
# Validators that need the network (ATT&CK / D3FEND downloads) stay in CI; this is the quick local check.
SKIP_VALIDATORS = {"attacktag", "d3_fendtag"}

# Fields worth showing by default. Everything else is still searchable; ask for it with `fields`.
DEFAULT_FIELDS = [
    "@timestamp", "host.name", "user.name", "event.code", "event.action",
    "process.executable", "process.command_line", "process.parent.executable",
    "process.parent.command_line", "process.pe.original_file_name", "source.ip",
    "winlog.event_data.LogonType", "winlog.event_data.TargetUserName",
    "winlog.event_data.IpAddress", "winlog.event_data.WorkstationName",
    "winlog.event_data.ShareName", "winlog.event_data.RelativeTargetName",
    "event.provider", "event.outcome", "cloud.region", "user.target.name", "user_agent.original",
    "aws.cloudtrail.user_identity.type", "aws.cloudtrail.user_identity.arn",
    "aws.cloudtrail.request_parameters", "aws.cloudtrail.error_code",
]

server = MCPServer(
    name="rulewright-siem",
    instructions=(
        "Read-only access to the rulewright lab SIEM (Elasticsearch, ECS field names). "
        "Use get_fields to learn real field names before writing a Sigma rule, search_events to look at "
        "real events, convert_rule to see the Lucene a rule becomes, preview_rule to measure how often it "
        "fires on live telemetry, and export_fixture to capture events as test fixtures. "
        "This server cannot deploy rules or change anything in the SIEM."
    ),
)

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
WRITES_FILE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)


# ----------------------------------------------------------------------------- helpers

def _client() -> httpx.Client:
    url, key = os.environ.get("ES_URL"), os.environ.get("ES_API_KEY")
    if not url or not key:
        raise ToolError("ES_URL and ES_API_KEY are not set in the server's environment.")
    ca = os.environ.get("ES_CA_CERT")          # path to the stack CA; without it the lab's self-signed cert is accepted
    return httpx.Client(base_url=url.rstrip("/"), headers={"Authorization": f"ApiKey {key}"},
                        verify=ca if ca else False, timeout=30.0)


def _search(body: dict[str, Any], index: str = INDEX) -> dict[str, Any]:
    try:
        with _client() as es:
            r = es.post(f"/{index}/_search", json=body)
    except httpx.HTTPError as e:
        raise ToolError(f"Cannot reach Elasticsearch: {type(e).__name__}: {e}") from e
    if r.status_code == 401 or r.status_code == 403:
        raise ToolError(f"Elasticsearch rejected the API key (HTTP {r.status_code}).")
    if r.status_code != 200:
        raise ToolError(f"Elasticsearch HTTP {r.status_code}: {r.text[:400]}")
    return r.json()


def _check_minutes(minutes: int) -> None:
    if not 1 <= minutes <= MAX_MINUTES:
        raise ToolError(f"minutes must be between 1 and {MAX_MINUTES} (30 days).")


def _index_for(dataset: str | None) -> str:
    if dataset is None:
        return INDEX
    if dataset not in DATASETS:
        raise ToolError(f"dataset must be one of {list(DATASETS)}.")
    return f"logs-{dataset}-*"


def _flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    """{'process': {'name': 'net.exe'}} -> {'process.name': 'net.exe'}"""
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(_flatten(v, f"{prefix}{k}."))
    else:
        out[prefix[:-1]] = obj
    return out


def _project(source: dict[str, Any], fields: list[str]) -> dict[str, Any]:
    flat = _flatten(source)
    return {f: flat[f] for f in fields if f in flat}


def _load_rule_text(sigma_yaml: str | None, rule_path: str | None) -> str:
    """A rule comes either inline or as a path under rules/ - exactly one of the two."""
    if bool(sigma_yaml) == bool(rule_path):
        raise ToolError("Pass exactly one of sigma_yaml (inline YAML) or rule_path (a .yml under rules/).")
    if sigma_yaml:
        if "\n" not in sigma_yaml.strip():
            raise ToolError("sigma_yaml arrived as a single line, so its line breaks were lost in transit. "
                            "Send it with newlines preserved, or pass rule_path instead.")
        return sigma_yaml
    path = (REPO / rule_path).resolve()
    if RULES_DIR.resolve() not in path.parents or path.suffix != ".yml":
        raise ToolError("rule_path must be a .yml file under rules/, e.g. rules/lateral_movement/net_use_admin_share.yml")
    if not path.is_file():
        raise ToolError(f"{rule_path} does not exist.")
    return path.read_text(encoding="utf-8")


def _parse_rule(sigma_yaml: str) -> SigmaCollection:
    try:
        collection = SigmaCollection.from_yaml(sigma_yaml)
    except SigmaError as e:
        raise ToolError(f"Sigma parse error: {e}") from e
    except Exception as e:  # YAML syntax errors and friends
        raise ToolError(f"YAML error: {type(e).__name__}: {e}") from e
    if len(collection.rules) != 1:
        raise ToolError(f"Expected exactly one rule, got {len(collection.rules)}.")
    return collection


def _validate(collection: SigmaCollection) -> list[dict[str, str]]:
    chosen = {cls for name, cls in core_validators.items() if name not in SKIP_VALIDATORS}
    issues = SigmaValidator(validators=chosen).validate_rules(collection.rules)
    return [{"validator": type(i).__name__, "severity": i.severity.name.lower(), "description": i.description}
            for i in issues]


def _convert(collection: SigmaCollection) -> str:
    try:
        queries = make_backend().convert(collection)
    except SigmaError as e:
        raise ToolError(f"Sigma conversion error: {e}") from e
    if len(queries) != 1:
        raise ToolError(f"Expected one query from conversion, got {len(queries)}.")
    return queries[0]


def _rule_summary(collection: SigmaCollection) -> dict[str, Any]:
    r = collection.rules[0]
    return {
        "title": r.title,
        "id": str(r.id) if r.id else None,
        "status": r.status.name.lower() if r.status else None,
        "level": r.level.name.lower() if r.level else None,
        "tags": [str(t) for t in r.tags],
        "logsource": {k: v for k, v in (("category", r.logsource.category), ("product", r.logsource.product),
                                        ("service", r.logsource.service)) if v},
    }


# ----------------------------------------------------------------------------- tools

@server.tool(annotations=READ_ONLY)
def search_events(query: str, minutes: int = 60, size: int = 20,
                  dataset: str | None = None, fields: list[str] | None = None) -> dict[str, Any]:
    """Run a Lucene query_string over the lab's logs-* data streams and return matching events,
    newest first, projected to a compact set of ECS fields.

    Args:
      query: Lucene syntax, as in Kibana's Discover in Lucene mode, e.g.
             'data_stream.dataset:"windows.sysmon_operational" AND event.code:1 AND process.name:net.exe'
      minutes: look back this many minutes (1..43200).
      size: events to return (1..100). `total` tells you how many matched in all.
      dataset: optional, one of "windows.sysmon_operational", "system.security" or
               "aws.cloudtrail" to narrow the index.
      fields: optional list of dotted field names to return instead of the default projection
              (use get_fields to discover names).
    """
    _check_minutes(minutes)
    if not 1 <= size <= MAX_SIZE:
        raise ToolError(f"size must be between 1 and {MAX_SIZE}.")
    if not query.strip():
        raise ToolError("query is empty.")
    wanted = fields or DEFAULT_FIELDS
    body = {
        "size": size,
        "track_total_hits": True,
        "sort": [{"@timestamp": "desc"}],
        "_source": wanted,
        "query": {"bool": {"filter": [
            {"query_string": {"query": query, "analyze_wildcard": True}},
            {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
        ]}},
    }
    resp = _search(body, _index_for(dataset))
    total = resp["hits"]["total"]
    return {
        "query": query,
        "minutes": minutes,
        "total": total["value"],
        "total_relation": total["relation"],
        "returned": len(resp["hits"]["hits"]),
        "events": [_project(h["_source"], wanted) for h in resp["hits"]["hits"]],
    }


@server.tool(annotations=READ_ONLY)
def get_fields(data_stream: str, prefix: str = "") -> dict[str, Any]:
    """List field names and types from the production mapping snapshot of a data stream, so rules
    use fields that really exist (e.g. process.command_line is a case-sensitive `wildcard` field;
    process.executable has a `.caseless` sub-field).

    Args:
      data_stream: e.g. "logs-windows.sysmon_operational-default", "logs-system.security-default" or
                   "logs-aws.cloudtrail-default".
      prefix: only fields starting with this, e.g. "process." or "winlog.event_data.". Answers are
              capped at 200 fields; narrow the prefix if `truncated` is true.
    """
    available = sorted(p.stem for p in MAPPINGS_DIR.glob("*.json"))
    if data_stream not in available:
        raise ToolError(f"No mapping snapshot for {data_stream!r}; available: {available}.")
    snap = json.loads((MAPPINGS_DIR / f"{data_stream}.json").read_text(encoding="utf-8"))

    def walk(props: dict[str, Any], base: str = ""):
        for name, node in props.items():
            path = f"{base}{name}"
            if "properties" in node:
                yield from walk(node["properties"], path + ".")
            if "type" in node:
                row = {"field": path, "type": node["type"]}
                if node.get("fields"):
                    row["multi_fields"] = {k: v.get("type") for k, v in node["fields"].items()}
                yield row

    rows = [r for r in walk(snap["mappings"]["properties"]) if r["field"].startswith(prefix)]
    rows.sort(key=lambda r: r["field"])
    return {
        "data_stream": data_stream,
        "exported_from": snap.get("exported_from"),
        "matched": len(rows),
        "truncated": len(rows) > MAX_FIELDS,
        "fields": rows[:MAX_FIELDS],
    }


@server.tool(annotations=READ_ONLY)
def convert_rule(sigma_yaml: str | None = None, rule_path: str | None = None) -> dict[str, Any]:
    """Parse a Sigma rule, run the local validators, and convert it with the exact pipeline CI and the
    deploy use (pipelines/sigma_backend.py). Returns the query and any validation issues.
    Nothing is sent to the SIEM.

    Give the rule one of two ways:
      sigma_yaml: the complete rule as YAML text, line breaks intact (single-line form fields
                  flatten YAML and it will be rejected); or
      rule_path: a rule already in the repo, e.g. "rules/lateral_movement/net_use_admin_share.yml".
    """
    collection = _parse_rule(_load_rule_text(sigma_yaml, rule_path))
    issues = _validate(collection)
    return {**_rule_summary(collection), "query": _convert(collection), "issues": issues,
            "note": "attacktag/d3_fendtag validators run in CI only."}


@server.tool(annotations=READ_ONLY)
def preview_rule(sigma_yaml: str | None = None, rule_path: str | None = None,
                 minutes: int = 1440, sample: int = 5) -> dict[str, Any]:
    """Convert a Sigma rule and run it against live telemetry to see how often it would fire:
    total hits in the window, hits by host and by user and by day, and a few sample events. Use this
    to judge noise before opening a pull request.

    Args:
      sigma_yaml: the complete rule as YAML text with line breaks intact; or
      rule_path: a rule already in the repo, e.g. "rules/lateral_movement/net_use_admin_share.yml".
      minutes: look back this many minutes (1..43200); default one day.
      sample: sample events to return (0..100).
    """
    _check_minutes(minutes)
    if not 0 <= sample <= MAX_SIZE:
        raise ToolError(f"sample must be between 0 and {MAX_SIZE}.")
    collection = _parse_rule(_load_rule_text(sigma_yaml, rule_path))
    query = _convert(collection)
    body = {
        "size": sample,
        "track_total_hits": True,
        "sort": [{"@timestamp": "desc"}],
        "_source": DEFAULT_FIELDS,
        "query": {"bool": {"filter": [
            {"query_string": {"query": query, "analyze_wildcard": True}},
            {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
        ]}},
        "aggs": {
            "by_host": {"terms": {"field": "host.name", "size": 10}},
            "by_user": {"terms": {"field": "user.name", "size": 10}},
            "by_day": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day"}},
        },
    }
    resp = _search(body)
    aggs = resp.get("aggregations", {})
    buckets = lambda name: {b["key_as_string" if "key_as_string" in b else "key"]: b["doc_count"]
                            for b in aggs.get(name, {}).get("buckets", [])}
    return {
        **_rule_summary(collection),
        "query": query,
        "minutes": minutes,
        "total": resp["hits"]["total"]["value"],
        "by_host": buckets("by_host"),
        "by_user": buckets("by_user"),
        "by_day": buckets("by_day"),
        "sample": [_project(h["_source"], DEFAULT_FIELDS) for h in resp["hits"]["hits"]],
    }


@server.tool(annotations=WRITES_FILE)
def export_fixture(query: str, name: str, minutes: int = 20160, max_events: int = 50,
                   overwrite: bool = False) -> dict[str, Any]:
    """Export events matching a Lucene query to tests/fixtures/<name>.json, in the exact format the
    CI replay loads (a JSON list of _source documents). Names must start with attack_ or benign_.
    AWS events are redacted first (IPs, account IDs, names, key IDs) because the repo is public.
    Refuses to overwrite an existing fixture unless overwrite is true, and writes nothing when the
    query matches no events.

    Args:
      query: Lucene query_string, as for search_events.
      name: fixture name such as "attack_net_use_admin_share" (lowercase, digits, underscores).
      minutes: look back this many minutes (1..43200); default 14 days.
      max_events: cap on events written (1..200).
      overwrite: replace an existing fixture file of the same name.
    """
    _check_minutes(minutes)
    if not 1 <= max_events <= MAX_EXPORT:
        raise ToolError(f"max_events must be between 1 and {MAX_EXPORT}.")
    if not FIXTURE_NAME.match(name):
        raise ToolError("name must match ^(attack|benign)_[a-z0-9_]{3,60}$ .")
    path = (FIXTURES_DIR / f"{name}.json").resolve()
    if path.parent != FIXTURES_DIR.resolve():
        raise ToolError("fixture path escaped tests/fixtures/.")
    if path.exists() and not overwrite:
        raise ToolError(f"{path.relative_to(REPO).as_posix()} exists; pass overwrite=true to replace it.")
    body = {
        "size": max_events,
        "sort": [{"@timestamp": "desc"}],
        "query": {"bool": {"filter": [
            {"query_string": {"query": query, "analyze_wildcard": True}},
            {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
        ]}},
    }
    hits = redact_events([h["_source"] for h in _search(body)["hits"]["hits"]])
    if not hits:
        raise ToolError("The query matched no events in the window; nothing was written.")
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(hits, indent=2) + "\n", encoding="utf-8")
    datasets = Counter(h.get("data_stream", {}).get("dataset", "?") for h in hits)
    return {
        "path": path.relative_to(REPO).as_posix(),
        "events": len(hits),
        "datasets": dict(datasets),
        "newest": hits[0].get("@timestamp"),
        "oldest": hits[-1].get("@timestamp"),
        "next": "reference this file from a case in tests/cases/ with expect: all (attack) or none (benign).",
    }


if __name__ == "__main__":
    server.run()  # stdio
