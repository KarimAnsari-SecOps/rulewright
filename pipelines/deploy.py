"""Deploy every Sigma rule in rules/ to Kibana as a detection rule.

Usage:
  uv run pipelines/deploy.py --dry-run      # convert only; write build/rules.ndjson (CI check)
  uv run pipelines/deploy.py                # convert and import into Kibana (production job)

Credentials come from KIBANA_URL and KIBANA_API_KEY in the environment; in GitHub Actions
those are secrets on the protected 'production' environment, so this only ever runs after
a human approves the deployment.

How it works:
  1. Converts the rules with the same backend and pipeline CI tests them with (Lucene
     backend, ecs_windows pipeline), in the backend's Kibana rule-import format.
  2. Normalizes a few fields: Kibana's severity vocabulary, a 10-minute window for a
     5-minute schedule so ingest lag can't open gaps, tags that mark the rule as
     pipeline-managed, and removal of read-only export fields.
  3. Imports the bundle with overwrite=true. Kibana matches on rule_id, which is the
     Sigma rule id, so re-running is idempotent: changed rules update, unchanged ones
     are rewritten identically, nothing is duplicated.
"""
import argparse, json, os, sys
import requests
from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.pipelines.sysmon import sysmon_pipeline

RULES_DIR = "rules"
BUNDLE = os.path.join("build", "rules.ndjson")
INTERVAL_MIN, LOOKBACK_MIN = 5, 5          # run every 5 min, look back 10 min
SEVERITY = {"informational": "low", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
READ_ONLY = ("id", "immutable", "output_index", "throttle")   # export-only fields; not for import
ENABLED_STATUSES = {"test", "stable"}   # experimental and deprecated rules deploy disabled

def build_bundle() -> list[dict]:
    backend = LuceneBackend(processing_pipeline=sysmon_pipeline() + ecs_windows(),
                            index_names=["logs-*"], schedule_interval=INTERVAL_MIN)
    collection = SigmaCollection.load_ruleset([RULES_DIR])
    rules = backend.convert(collection, output_format="siem_rule_ndjson")
    status = {str(r.id): (r.status.name.lower() if r.status else "experimental") for r in collection.rules}
    # Optional `investigation_guide:` block in a rule becomes the Kibana rule's Investigation guide tab.
    guides = {str(r.id): r.custom_attributes["investigation_guide"].strip()
              for r in collection.rules if r.custom_attributes.get("investigation_guide")}
    for r in rules:
        r["name"] = r["name"].removeprefix("SIGMA - ")
        r["severity"] = SEVERITY.get(r["severity"], "low")
        r["from"] = f"now-{INTERVAL_MIN + LOOKBACK_MIN}m"
        r["meta"] = {"from": f"{LOOKBACK_MIN}m"}
        r["tags"] = sorted(set(r["tags"]) | {"rulewright", "sigma"})
        r["enabled"] = status[r["rule_id"]] in ENABLED_STATUSES
        if r["rule_id"] in guides:
            r["note"] = guides[r["rule_id"]]
        for key in READ_ONLY:
            r.pop(key, None)
    return rules


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--dry-run", action="store_true", help="convert and write the bundle; do not import")
    args = p.parse_args()

    rules = build_bundle()
    os.makedirs(os.path.dirname(BUNDLE), exist_ok=True)
    with open(BUNDLE, "w", encoding="utf-8") as f:
        for r in rules:
            f.write(json.dumps(r) + "\n")
    print(f"Built {len(rules)} rule(s) into {BUNDLE}:")
    for r in rules:
        print(f"  {r['rule_id']}  {r['severity']:<8}  {'enabled' if r['enabled'] else 'disabled':<8}  {r['name']}")
    if args.dry_run:
        return 0

    url, key = os.environ.get("KIBANA_URL"), os.environ.get("KIBANA_API_KEY")
    if not url or not key:
        sys.exit("Set KIBANA_URL and KIBANA_API_KEY environment variables")

    with open(BUNDLE, "rb") as f:
        resp = requests.post(f"{url.rstrip('/')}/api/detection_engine/rules/_import",
                             params={"overwrite": "true"},
                             headers={"Authorization": f"ApiKey {key}", "kbn-xsrf": "true"},
                             files={"file": ("rules.ndjson", f, "application/ndjson")},
                             timeout=120)
    if resp.status_code != 200:
        sys.exit(f"Import failed: HTTP {resp.status_code}: {resp.text[:1000]}")
    result = resp.json()
    print(f"\nKibana imported {result.get('success_count', 0)} of {result.get('rules_count', len(rules))} rule(s)")
    for err in result.get("errors", []):
        print(f"  ERROR rule_id={err.get('rule_id')}: {err.get('error', {}).get('message')}")
    return 0 if result.get("success") and not result.get("errors") else 1


if __name__ == "__main__":
    sys.exit(main())