---
name: noise-review
description: How to read preview_rule results for a draft Sigma rule in rulewright and decide whether to keep it, tighten it, add a filter, or drop it. Use after every preview_rule call while drafting a detection.
---

# Reading a rule preview

`preview_rule` returns `total`, `by_host`, `by_user`, `by_day` and sample events for a window. The question is never "is the number small" but "can I explain every hit, and would an analyst thank me for it".

## 1. Account for every hit

Sort the hits into three groups, using `search_events` on anything the sample does not show:

- **Attack**: the events from the technique run you were told about (by timestamp, host, user).
- **Explained benign**: activity you can name, for example a scheduled task, an admin's routine command, Group Policy, software installation.
- **Unexplained**: anything else. An unexplained hit blocks the rule until it is explained; do not hand back a rule with hits you cannot account for.

If an attack event is missing from the hits, the rule is wrong. Fix that before thinking about noise.

## 2. Read the shape, not just the total

- **One host, one user, clustered in time** around the attack run: usually the attack. Good.
- **Many hosts or many users**: the rule matches normal behavior. Tighten the anchor; a filter will not save it.
- **A steady daily count** in `by_day`: something scheduled or automated. Identify the parent process and the account before deciding anything.
- **Machine accounts (`*$`) or `SYSTEM`** in `by_user`: system behavior. Usually tighten the selection rather than filter.

## 3. Decide

Use this order. Stop at the first that applies.

1. **Tighten the anchor** when benign hits share something the attack does not have, or lack something it has (a specific argument, parent process, path). This is the preferred fix: it removes noise without creating a list to maintain.
2. **Add a filter** only when one named, stable benign source causes the remaining hits, and it cannot be excluded by the anchor. The filter must be narrow (one parent image, one account, one path), named `filter_<why>`, and backed by a benign fixture that `covers` it.
3. **Lower the level** when the remaining benign hits are rare and an analyst can dismiss them in under a minute with the investigation guide. A `low` rule with a few explainable hits is useful.
4. **Drop the idea** when the activity is indistinguishable from normal administration on this telemetry. Report what extra telemetry or sequence would make it detectable instead.

Never filter on a value an attacker controls, such as a command-line string the attacker typed, a file name in a user-writable folder, or a process name without its path. That only teaches the rule to ignore the attacker.

## 4. Expected volume

For this lab over 14 days:

- `high`: zero benign hits.
- `medium`: no more than a handful, each explained in the report.
- `low`: more is acceptable if every source is named and the investigation guide says how to dismiss each one.

## 5. Write it down

The report's Evidence section lists the totals, each attack event matched, and each benign source with its count and why it is acceptable or how it was excluded.