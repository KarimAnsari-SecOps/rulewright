---
name: draft-detections
description: End-to-end workflow for drafting a new detection for one ATT&CK technique in rulewright - coverage check, research, rule draft, live preview, fixtures and case file. Use when asked to draft, write or propose a detection for a technique ID.
---

# Draft a detection for one technique

Input: one ATT&CK technique ID (for example `T1059.001`). Output: three files plus a short report. Do the steps in order and do not skip the checks; each one exists because something went wrong without it.

You can read the repository and use the `rulewright-siem` and `rulewright-intel` MCP tools. You cannot run shell commands, browse the web, commit, push or deploy - a human does those after reviewing your work.

## 1. Check coverage first

- `rules_for_technique` with the technique ID.
- If an exact rule exists and is enabled, stop and report it: say whether you see a gap worth a second rule (different telemetry, a variant the first rule misses) and stop there unless the gap is concrete.
- Note any related rules (parent technique or sibling sub-techniques) so the new rule does not overlap them.

## 2. Understand the technique

- `lookup_technique`. Read the detection strategy's analytics and their log sources: they say which telemetry should see this (for example Sysmon EventCode=1).
- If none of those log sources exist in the lab (see `get_fields` data streams: Sysmon operational, the Security log and AWS CloudTrail), stop and report the telemetry gap instead of writing a rule against data that is not collected.

## 3. Look at the lab's real events

- Ask the human which time window holds the attack run if it is not given. Never guess that an event is the attack.
- `search_events` for the technique's activity over that window (start broad: data stream, then event code and process name, or `event.provider` and `event.action` for CloudTrail), then narrow until you can point at the exact attack events by timestamp, host, user and command line.
- Search the same pattern across the last 14 days without the attack window to see what benign activity looks like. Those events are your near-misses.

## 4. Draft the rule

- Follow the `sigma-authoring` skill exactly.
- Save it as `rules/<tactic>/<snake_case_name>.yml`.
- `convert_rule` with `rule_path`. Fix every issue it reports.

## 5. Preview against live telemetry

- `preview_rule` with `rule_path`, `minutes: 20160`, `sample: 10`.
- Every attack event from step 3 must be matched. Every other hit must be explained, event by event, in the report.
- Apply the `noise-review` skill to decide whether to tighten the rule, add a filter backed by a benign event, or stop.
- Repeat steps 4-5 at most three times. If it still does not hold, stop and report why.

## 6. Capture fixtures

- Follow the `fixture-capture` skill.
- `export_fixture` once for the attack events (`attack_<rule_name>`) and once for the benign near-misses (`benign_<rule_name>`). Queries must be narrower than the rule, so a fixture cannot silently pick up unrelated events.

## 7. Write the case file

`tests/cases/<rule_name>.yml`:

```yaml
rule: rules/<tactic>/<rule_name>.yml
fixtures:
  - file: tests/fixtures/attack_<rule_name>.json
    expect: all
  - file: tests/fixtures/benign_<rule_name>.json
    expect: none
    covers: filter_<name>    # one entry per filter, only if the benign fixture exercises it
```

## 8. Report

End with a report a reviewer can read in two minutes. It becomes the pull request description.

- **Technique**: ID, name, the ATT&CK analytic the rule implements.
- **Logic**: what the rule matches and why, in three to five bullets.
- **Evidence**: preview totals; the attack events matched (timestamp, host, user); every other hit and why it is acceptable.
- **Fixtures**: file names and event counts.
- **Known gaps**: variants this rule will miss, and why that is acceptable for now.
- **Open questions** for the reviewer, if any.
