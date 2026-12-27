---
name: sigma-authoring
description: House rules for writing a Sigma rule in rulewright. Use whenever drafting or editing a file under rules/, so the rule converts cleanly, matches the lab's real telemetry, and passes CI on the first try.
---

# Writing a Sigma rule in rulewright

These rules come from mistakes already made in this repo. Follow them exactly; when one does not fit the technique in front of you, say so in the rule's description instead of quietly breaking it.

## 1. Start from events, never from memory

- Before writing a field name, confirm it exists: `get_fields` on the data stream the rule will read (`logs-windows.sysmon_operational-default` for Sysmon, `logs-system.security-default` for the Security log, `logs-aws.cloudtrail-default` for CloudTrail).
- Before writing a value, look at real events with `search_events`. Copy command-line shapes from what the lab actually logs, not from blog posts.
- Write Sigma field names (`Image`, `CommandLine`, `ParentImage`, `OriginalFileName`, `TargetUserName`, `LogonType`). The `sysmon` + `ecs_windows` pipelines map them to ECS. Never write ECS names like `process.command_line` in a rule.
- For CloudTrail, write CloudTrail's own names (`eventSource`, `eventName`, `errorCode`, `userIdentity.type`, `requestParameters.userName`). `pipelines/cloudtrail_ecs.yml` maps them, and conversion fails on a field it does not know.

## 2. Logsource

- Sysmon telemetry: `category: process_creation` (or `network_connection`, `file_event`, etc.) with `product: windows`. The `sysmon` pipeline turns the category into the Sysmon channel and event ID; without it the query has no event constraint at all.
- Security log: `product: windows`, `service: security`, and select the event ID explicitly (`EventID: 4624`).
- CloudTrail: `product: aws`, `service: cloudtrail`. Always select `eventSource` and `eventName` together, because different AWS services reuse the same event names. CloudTrail values are case-sensitive. On `requestParameters.*`, `responseElements.*` and `additionalEventData.*`, use only exact values or `|startswith`: Elasticsearch cannot run `contains`, `endswith` or `re` on those fields.
- In CloudTrail rules, never match on `userAgent` or on resource names the test tool chose (anything containing `stratus`). A real attacker picks different ones. `mfaAuthenticated` is `false` for every IAM Identity Center session, so it is not evidence of a missing MFA.
- Run `convert_rule` and check the query starts with the channel and event code you meant. If it does not, the logsource is wrong.

## 3. Matching values

- `process.command_line` is a case-sensitive `wildcard` field in this lab. `NET USE` and `net use` are different strings. Prefer anchors that do not depend on case (an image path via `Image|endswith`, which maps to the `.caseless` field), and list the realistic case variants of any command-line keyword that matters.
- Command lines are not normalised. PowerShell logs the quoted full path (`"C:\WINDOWS\system32\net.exe" use ...`); cmd logs the bare name with whatever spacing was typed (`net  user`). Never assume a literal prefix like `net.exe use` or single spaces; match the keyword with its surrounding spaces (`' use '`) instead.
- Match the binary two ways: `Image|endswith` the path **or** `OriginalFileName` the PE name, as a list under one selection. That catches a renamed copy.
- Include known proxies and helpers: `net.exe` hands some subcommands to `net1.exe`; attackers can call `net1.exe` directly. Check the lab events for the child process before deciding.
- Backslashes in values are literal unless followed by a wildcard: `'\\?$'` means backslash, any one character, dollar sign.
- When a program accepts the same argument abbreviated, in any letter case, or with a different prefix character (PowerShell's `-EncodedCommand` also works as `-enc`, `-ENC`, `-e`, `/ec`), match it with `CommandLine|re` instead of a list of `contains` strings. `process.command_line` is case-sensitive, so a list only catches the spellings someone thought of. Write one character class per letter (`[Ee][Nn][Cc]`), write spaces as `[ ]`, and start and end the pattern with `.*`. Never use `(?i)`: Elasticsearch accepts it and the rule then matches nothing. Prove the pattern with `preview_rule` against attack events that use at least two different spellings.
- Cover every spelling the program accepts. Do not leave a working variant out because it is rare: an attacker who reads the rule only needs the one you skipped.
- Do not add a condition (payload length, argument position) unless a benign fixture shows it is needed. Each extra condition is another way to miss.

## 4. Structure

- Name selections `selection_<what>` and filters `filter_<why>`; the condition is `all of selection_* and not 1 of filter_*` or simpler.
- Every `filter_*` must be justified by a benign event and covered by a benign fixture with `covers: filter_<name>` in the case file. A filter with nothing to cover it is a guess.
- Prefer one precise rule over one broad rule plus many filters. Anchor the logic on something specific to the technique as observed (a unique string, argument or field value), then strengthen it with independent anchors from the same event (image, command line, parent process, user context) so the rule stays precise without an ever-growing list of filters. When the behavior is only distinctive as a sequence of events, say so in the report and propose the sequence as a follow-up rule; this pipeline does not deploy correlation or sequence rules yet. 

## 5. Metadata

- `title`: what happened, in plain words ("Admin Share Mounted via Net.exe").
- `id`: a new random UUIDv4. Never reuse one.
- `status: experimental` always. Only a human promotes to `test` (deployed enabled) after the rule has fired correctly in the lab.
- `tags`: hyphenated ATT&CK tactic and the technique, lowercase: `attack.lateral-movement`, `attack.t1021.002`. Underscores fail the validator.
- `level`: `low` for tripwires and hunting leads, `medium` when a human should look the same day, `high` only for activity with no plausible benign explanation in this lab.
- `description`: what it detects, why it matters, and what the lab events looked like (parent process, quoting, user). Two to six lines. 
- `investigation_guide`: a separate top-level field (YAML block, `|`) with numbered triage steps for a SOC analyst: what to check first (parent process, user, host role, timing), what benign explanation would look like and how to confirm it, what confirms a true positive, and the next pivot (related events, other hosts). Deploy publishes it as the Kibana rule's Investigation guide. 
- `falsepositives`: concrete situations, not "unknown".
- `author: Karim Ansari`, `date`: today, `references`: the ATT&CK technique URL.

## 6. Before handing the rule back

1. `convert_rule` returns no issues and the expected channel/event code.
2. `preview_rule` over 14 days (`minutes: 20160`): every attack event you generated is matched, and the total is explainable event by event. Zero hits means the rule or the telemetry is wrong; dozens of hits from many hosts or users means it is too broad.
3. The file is saved as `rules/<tactic>/<snake_case_name>.yml` with a `.yml` extension. `.yaml` is silently skipped by every stage of the pipeline so avoid using it.
