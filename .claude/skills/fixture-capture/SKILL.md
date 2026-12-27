---
name: fixture-capture
description: How to capture attack and benign test fixtures for a rulewright detection with export_fixture, and what a benign fixture must contain. Use when a draft rule is ready for fixtures and its case file.
---

# Capturing fixtures

Fixtures are real lab events saved under `tests/fixtures/`. CI replays them on every pull request: the attack fixture must fire, the benign fixture must stay silent. A fixture is evidence, so it must contain exactly what it claims to contain.

## 1. Attack fixture

- Name: `attack_<rule_name>`, where `<rule_name>` is the rule's file name without `.yml`.
- Query: narrower than the rule. Pin the exact attack events by host, user and a distinctive part of the command line (for CloudTrail: `event.action` plus the resource name in `aws.cloudtrail.request_parameters`), and use the time window the human gave you. A fixture query that is just the rule's query proves nothing.
- Every event in it must be one the rule should catch. Check the result's event count against what you saw in `search_events`.
- Expect in the case file: `all`.

## 2. Benign fixture

- Name: `benign_<rule_name>`.
- Contents: near-misses, meaning events that look like the attack but are not. They share the binary, the parent, a keyword or a target with the attack, and differ in the detail the rule depends on. Events with nothing in common with the attack test nothing.
- Cover each anchor of the rule: for every condition the rule requires, include at least one benign event that passes the others but fails that one. For example, for a rule on `net use \\host\IPC$`: `net use` with no path, `net use Z: \\host\NETLOGON` (a path but no `$` share), `net time \\host` (a path but no `use`), `net user` (same binary, different verb).
- Cover each filter: for every `filter_*`, include the benign events that filter exists for, and list `covers: filter_<name>` in the case file.
- If the near-misses do not exist in the lab yet, stop and ask the human to run them. Give the exact commands, which user should run them, and on which host. Do not export unrelated events to fill the fixture.
- Expect in the case file: `none`.

## 3. Hygiene

- `max_events` no higher than needed: 2 to 10 attack events, up to 20 benign.
- Never pass `overwrite: true` unless the human asked for the fixture to be replaced.
- Fixtures hold lab data only (lab hostnames, the `lab.local` domain, `noob.two` and other lab accounts). If an event shows anything that is not lab data, stop and report it.
- `export_fixture` redacts AWS events (IPs, location, account IDs, user names, key IDs) before writing them. Open the file and confirm that no real IP address or 12-digit account ID is left.

## 4. Check before handing back

- Both files exist and their event counts match what you expected.
- The case file at `tests/cases/<rule_name>.yml` names the rule and both fixtures, with `expect` set and a `covers` entry for every filter.
