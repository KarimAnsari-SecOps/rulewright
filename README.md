# rulewright

A detection-engineering home lab built as code, covering Windows and AWS. A small Active Directory range ships Sysmon and Security telemetry, and a Terraform-managed AWS sandbox account ships CloudTrail, to one Elastic SIEM. Detections are written as [Sigma](https://sigmahq.io/) rules, tested in CI against events captured from real attack runs, reviewed as pull requests, and deployed to Kibana through a gated pipeline.

An AI agent drafts new detections from live telemetry. It works through two MCP servers split by trust boundary, and it cannot run attacks, merge or deploy. A human does all three.

Everything in this repo is reproducible from the instructions below. Nothing in it is a secret: credentials come from environment variables or GitHub secrets, never from files.

## Architecture

```mermaid
flowchart LR
  subgraph range["Desktop: VMware Workstation Pro, isolated 10.10.10.0/24"]
    dc["Windows Server 2022<br/>DC, lab.local"]
    ws["Windows 11<br/>domain-joined workstation"]
    pf["pfSense CE<br/>only exit, default deny<br/>Tailscale subnet router"]
    dc --- pf
    ws --- pf
  end
  subgraph siem["AWS: EC2 Graviton, zero inbound ports"]
    fleet["Fleet Server"]
    es["Elasticsearch 8.17.10"]
    kb["Kibana"]
    fleet --- es
    kb --- es
  end
  pf -- "Tailscale" --> fleet
  subgraph sandbox["AWS: separate sandbox account, Terraform"]
    trail["CloudTrail<br/>all regions"] --> logs["S3 log bucket"]
    logs --> sqs["SQS queue"]
  end
  sqs -- "read-only cross-account role" --> fleet
  subgraph mcp["Desktop: MCP servers, one per trust boundary"]
    siemsrv["SIEM server<br/>one read-only API key"]
    intelsrv["Intel server<br/>no credentials"]
  end
  siemsrv -- "Tailscale, read" --> es
  intelsrv -- "HTTPS" --> feeds["ATT&CK STIX, CISA KEV"]
  agent["Detection agent<br/>drafts rules, cannot deploy"] --> siemsrv
  agent --> intelsrv
  agent -- "branch and pull request" --> ci["GitHub Actions"]
  ci -- "deploy via Tailscale-joined runner,<br/>human-approved" --> kb
  ci -- "OIDC, terraform plan only" --> sandbox
```

- **Range.** Two Windows VMs on a host-only network with no path to the internet except pfSense, whose LAN rules allow exactly two destinations: Fleet (8220) and Elasticsearch (9200) on the SIEM, over Tailscale. Everything else is logged and dropped. Each VM runs Sysmon with the [olafhartong modular config](https://github.com/olafhartong/sysmon-modular) and Elastic Agent 8.17.10, enrolled through Fleet.
- **SIEM.** Elasticsearch, Kibana and Fleet Server in Docker Compose on a t4g.large (Ubuntu 24.04, arm64). The security group has no inbound rules at all; every connection, including SSH, arrives over Tailscale. Fleet and Elasticsearch use certificates issued from the stack's own CA.
- **AWS sandbox.** A separate account, so attack emulation never runs where the SIEM lives. A multi-region CloudTrail trail writes to an S3 bucket, S3 notifies an SQS queue, and the Elastic Agent on the SIEM host reads both by assuming a read-only role. No access keys are stored for any of it.
- **Identity.** Tailscale ACL tags scope what can talk to what; the SIEM is `tag:siem`, and the range subnet is advertised by pfSense and approved in the admin console.

## How a detection ships

```mermaid
flowchart LR
  rule["Sigma rule<br/>rules/"] --> check["sigma check"]
  check --> convert["sigma convert<br/>Lucene, sysmon + ecs_windows + CloudTrail pipelines"]
  convert --> replay["Replay in CI<br/>Elasticsearch 8.17.10 container"]
  fixtures["Attack and benign fixtures<br/>tests/fixtures/"] --> replay
  replay --> review["Pull request review"]
  review --> deploy["Deploy to Kibana<br/>protected environment"]
```

1. **Write the rule** in Sigma, one file per detection, grouped by ATT&CK tactic. Field names are the ones that actually appear in this lab's events, confirmed in Discover, not the ones the documentation suggests.
2. **Capture fixtures.** Run the technique (by hand on the range, or with [Stratus Red Team](https://github.com/DataDog/stratus-red-team) in the AWS sandbox), confirm the event was recorded, then export the real documents from Elasticsearch with `pipelines/export_fixtures.py`. AWS events are redacted on export. Every rule gets an attack fixture that must fire and benign fixtures that must not. A filter with no benign fixture proving it is needed is a filter nobody will notice breaking.
3. **CI on every pull request** validates each rule (`sigma check`), converts it with the same backend and pipeline used for deployment, and replays the converted query against the fixtures in a throwaway Elasticsearch container, asserting hits on attack events and none on benign ones.
4. **Review.** A human reads the rule and the fixtures. CI proves the rule matches the fixture; the reviewer's job is to confirm the fixture is actually the attack.
5. **Deploy** through a protected GitHub environment with a required reviewer, to the Kibana detection-rules API, from a runner that reaches the SIEM only over Tailscale.

## Repository layout

```
rules/                 Sigma rules, one directory per ATT&CK tactic
tests/fixtures/        Captured events: attack_*.json must fire, benign_*.json must not
tests/mappings/        Snapshot of the production field mapping used by CI
tests/cases/           Per-rule test manifests tying rules to fixtures
pipelines/             export_fixtures.py, redact.py, replay.py, deploy.py, and the shared Sigma backend
                       (sigma_backend.py, cloudtrail_ecs.yml)
agent/                 run.py: starts the detection agent, checks its output, commits a branch
.claude/skills/        The agent's instructions: workflow, Sigma house rules, noise review, fixtures
servers/               MCP servers: siem_server.py (read-only SIEM), intel_server.py (ATT&CK, KEV, rule index)
.mcp.json              Server declarations for MCP clients; credentials referenced from the environment
infra/bootstrap/       Terraform: state bucket, budget alert, GitHub OIDC provider and plan role
infra/sandbox/         Terraform: CloudTrail trail, log bucket, SQS queue, SIEM reader role
.github/workflows/     CI, Terraform plan and deploy workflows
```

## Running locally

Requires [uv](https://docs.astral.sh/uv/). Python 3.14 is pinned in `.python-version`; uv installs it.

```powershell
uv sync --locked

# validate and convert every rule (the excluded validator is explained in ci.yml)
uv run sigma check --fail-on-issues -x d3_fendtag rules/
uv run sigma convert -t lucene -p sysmon -p ecs_windows -p pipelines/cloudtrail_ecs.yml rules/

# export fixtures from the SIEM; credentials only ever come from the environment
$env:ES_URL = "https://<siem-tailscale-ip>:9200"
$env:ES_API_KEY = "<encoded API key with read on logs-*>"
uv run pipelines/export_fixtures.py --query 'event.code:4624 AND winlog.event_data.LogonType:3' --minutes 30 --out tests/fixtures/example.json

# MCP servers in MCP Inspector (Node.js). Clients do not inherit your shell's environment,
# so the SIEM key is passed explicitly; the intel server needs nothing.
npx @modelcontextprotocol/inspector -e "ES_URL=$env:ES_URL" -e "ES_API_KEY=$env:ES_API_KEY" uv run --directory C:\dev\rulewright servers/siem_server.py
npx @modelcontextprotocol/inspector uv run --directory C:\dev\rulewright servers/intel_server.py
uv run servers/list_tools.py      # import both servers and print their tools; CI runs this too

# draft a detection for one technique, from a clean main; leaves a branch for review
uv run agent/run.py T1685.002 --window "<when, where and what was run>" --no-pr
```

## Detections

| Rule | Technique | Status |
|---|---|---|
| [Admin share mounted via net.exe](rules/lateral_movement/net_use_admin_share.yml) | [T1021.002](https://attack.mitre.org/techniques/T1021/002/) SMB/Windows Admin Shares | test, deployed enabled |
| [Non-admin user network logon to domain controller](rules/lateral_movement/non_admin_dc_logon.yml) | [T1021](https://attack.mitre.org/techniques/T1021/) Remote Services | experimental, deployed disabled |
| [PowerShell launched with an encoded command](rules/execution/powershell_encoded_command.yml) | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell | test, deployed enabled; drafted by the detection agent |
| [CloudTrail logging stopped](rules/defense_impairment/cloudtrail_logging_stopped.yml) | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) Disable or Modify Cloud Log | test, deployed enabled; drafted by the detection agent |
| [IAM access key created for a named user](rules/persistence/iam_access_key_created_for_other_user.yml) | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) Additional Cloud Credentials | test, deployed enabled; drafted by the detection agent |

## MCP servers

An agent's permissions come from which servers it can reach, not from instructions in its prompt, so each server holds exactly one kind of access and nothing else.

| Server | Holds | Tools | Cannot |
| --- | --- | --- | --- |
| `servers/siem_server.py` | one Elasticsearch API key with `read` on `logs-*` | `search_events`, `get_fields`, `convert_rule`, `preview_rule`, `export_fixture` | write to the SIEM, deploy a rule, touch the range |
| `servers/intel_server.py` | nothing | `lookup_technique`, `search_techniques`, `kev_recent`, `list_rules`, `rules_for_technique` | reach the SIEM or the range, write to the repo |

The SIEM server's only writes are fixture files under `tests/fixtures/`, named `attack_*` or `benign_*`, never overwritten without being asked. Both servers speak stdio, refuse out-of-range inputs with a plain-English reason, and keep credentials in the server process; nothing secret is ever returned to the model. `lookup_technique` returns ATT&CK's detection strategies and analytics, so an agent can read which log sources MITRE expects (for T1021.002: Sysmon event 1, Sysmon 3 and 22, Security 4624 and 4648) before it drafts a rule.

A third server that would run attack techniques on the range is deliberately not built. Execution is the highest blast radius in the system and the one place where a prompt injection carried in a log line could become code running on a host, so a human runs the technique and the agents do everything else.

## Detection agent

`agent/run.py` runs Claude Code headless against one ATT&CK technique. The agent checks existing coverage, finds the attack in live telemetry, drafts the rule, previews it against recent events, captures fixtures and writes a report that becomes the pull request description.

- **What limits it.** It has the two MCP servers, can write only rules and test cases, and gets fixtures through the SIEM server. It has no shell and no web access.
- **What checks it.** `run.py` rejects the draft unless it adds exactly one new `experimental` rule with fixtures and passes `sigma check`. Then CI replays it, and a human reviews, merges, promotes and approves the deploy.
- **How it improves.** Review findings go back into the skills. Its first PowerShell draft listed ten literal spellings of `-EncodedCommand` against a case-sensitive field. After one skill change, the next draft used a case-insensitive pattern, which a reviewer then widened to every prefix PowerShell accepts.

## Cloud and infrastructure as code

| Stack | Creates | Applied by |
| --- | --- | --- |
| `infra/bootstrap` | Remote state bucket, monthly budget alert, GitHub OIDC provider, read-only plan role | A human, rarely |
| `infra/sandbox` | Multi-region trail, versioned log bucket, SQS queue, cross-account reader role for the SIEM | A human, after CI plans the change |

- **CI holds no AWS keys.** A pull request that touches `infra/` exchanges its GitHub OIDC token for a one-hour, read-only role, then runs `terraform plan`. The only thing that role can write is Terraform's state lock file.
- **Checkov scans every change.** Each accepted finding carries its reason in the code as a `checkov:skip` comment.
- **The wrong account is refused.** `allowed_account_ids` stops Terraform from touching anything but the sandbox. Account IDs and the budget email come from the environment.
- **The first cloud rule catches its own blind spot.** In a live test, stopping the trail that feeds the SIEM for one minute still raised the alert.

## Status

- [x] Range: pfSense, DC, workstation, Sysmon and Elastic Agent shipping telemetry
- [x] SIEM: Elasticsearch, Kibana, Fleet Server; zero inbound, Tailscale only; TLS from the stack CA
- [x] First rule with attack and benign fixtures captured from real events
- [x] Sysmon process-creation rule shipped through the full pipeline, promoted to `test` and enabled
- [x] CI: validate and convert every rule on every pull request
- [x] CI: Elasticsearch service container and fixture replay with assertions
- [x] Production field-mapping snapshot so CI queries the same field types as Kibana
- [ ] GitHub App identity for automation (Contents and Pull requests only)
- [x] Protected `production` environment, Tailscale-joined runner, deploy to the Kibana rules API
- [x] AWS sandbox account in Terraform: remote state, GitHub OIDC, plan and Checkov on every pull request
- [x] CloudTrail to Elastic through S3 and SQS, with no stored keys
- [x] Two CloudTrail detections, each run through a Stratus Red Team attack, CI replay and a live alert
- [ ] Terraform `apply` from an approved environment (applied by hand today)
- [ ] Infrastructure as code for the range and SIEM host
- [ ] Correlation rules, for behavior that only stands out as a sequence
- [x] MCP servers: read-only SIEM server (search, field mapping, rule preview, fixture export) and credential-free intel server (ATT&CK detection strategies, CISA KEV, rule index), tested with MCP Inspector
- [x] Detection agent: technique in, Sigma rule drafted from real events, previewed, fixtures exported, pull request opened
- [ ] Lab server for allowlisted attack stimulus — deferred by design; a human runs the technique

## Notes from the build

Things that cost real time and are now encoded in the rules, scripts or workflow:

- `host.name` is already a `keyword` field in these indices, so `host.name.keyword` does not exist and querying it silently returns nothing. `winlog.event_data.TargetUserName` is analyzed text, so an exact match or `endswith: '$'` needs the `.keyword` sub-field. Field types are checked against the mapping, not assumed.
- `WorkstationName` is blank in Kerberos network logons; the source host is in `winlog.event_data.IpAddress`. A single `net use` produces dozens of 4624 events because Kerberos re-authenticates per service ticket.
- A stimulus that reuses a cached session or ticket produces no new event. Attack jobs clear state first (`net use * /delete /y`, `klist purge`) and verify the event on the host before anything is exported.
- Fleet Server must share Elasticsearch's network namespace in Compose, and agents must be assigned an output that resolves from the range, not the Compose-internal hostname. Healthy agents with no data means the wrong output.
- Sigma's v2 specification hyphenates tactic tags (`attack.lateral-movement`) and pySigma validates them against the STIX shortnames, so the older underscore form fails `attacktag` for a good reason. The validator stays on.
- pySigma's ruleset loader, the replay and the deploy all glob `*.yml` only. A rule saved as `.yaml` passes every stage by never being seen; CI fails on any other extension under `rules/` and `tests/cases/`.
- A generic Sigma category such as `process_creation` carries no event constraint through `ecs_windows` alone. The `sysmon` pipeline runs first and resolves it to the Sysmon channel and event ID, with no change to rules that name a Windows service directly.
- ECS `process.command_line` is a `wildcard` field with no lowercase sub-field in the Sysmon integration, so command-line matching is case-sensitive although Sigma is not (`process.executable.caseless` exists and the pipeline uses it). The fix is a custom component template plus a pipeline mapping; tracked as a follow-up.
- `net use` runs inside `net.exe`, while `net user` hands off to a `net1.exe` child. Rules match both images because `net1.exe` can be called directly.
- Tailscale on pfSense handles subnet routes in its userspace stack, so LAN-to-tailnet connections only work when pfSense source-NATs them to its own tailnet address. That outbound NAT rule binds to an interface group whose membership is runtime state and is lost when `tailscale0` is recreated at boot; a one-line cron re-asserts `ifconfig tailscale0 group Tailscale`.
- Elastic API keys: authenticate with the `encoded` value from the create response, not `api_key` or `id`.
- Network logons (4624 type 3) to a domain controller by ordinary users are routine: every workstation sign-in reads Group Policy from `SYSVOL` as that user. The first rule therefore fires on normal domain activity and is kept deployed but disabled as a documented tripwire. Its successors look at *what* was touched (event 5140 share access) and at the source (Sysmon process creation on the workstation).
- MCP clients hand a stdio server an allowlisted environment, not the shell's, and MCP Inspector spawns it from its own working directory. Credentials therefore go in explicitly (`-e` flags, or `env` in `.mcp.json`) and commands pin the project with `uv run --directory`.
- ATT&CK v18 moved detection guidance off the technique object into detection strategies and analytics, each naming its log sources; `x_mitre_detection` is empty now. The intel server reads the new objects.
- GitHub's OIDC subject for this repo includes immutable owner and repo IDs (`repo:<owner>@<id>/<repo>@<id>:pull_request`), so a trust policy written with names alone is refused. The CloudTrail record of the denied call shows the exact claim. Pinning the IDs also stops a recreated repo with the same name from inheriting the trust.
- CloudTrail can deliver an event 15 minutes or more after it happened. A rule that runs every 5 minutes and searches the last 10 by `@timestamp` can miss it without any error, so every rule searches by `event.ingested`.
- `mfaAuthenticated` is `false` for IAM Identity Center sessions even when the user passed MFA, because the MFA happened at the identity provider. It is not evidence of a missing MFA.
- Elasticsearch accepts `(?i)` in a Lucene regex, and the pattern then matches nothing. Case-insensitive matching is written as one character class per letter.
- The replay's filter check once looked only for a block named exactly `selection`, so rules with named selections skipped it silently. It now covers every `selection*` block.

## Security posture

- No inbound ports anywhere: the SIEM's security group is empty, the range sits behind a default-deny firewall, and the range and SIEM are reachable only over Tailscale.
- The CI token is scoped to `contents: read`. Deploys run only from the protected `production` environment with a required reviewer; nothing deploys on a green check alone. A dedicated GitHub App identity for automation is still to do.
- Agents get capability only through MCP servers split by trust boundary: the SIEM server holds one read-only key, the intel server holds nothing, and no server can deploy or execute. Credentials live in the server process and never enter a model's context.
- AWS access uses short-lived credentials only: Identity Center for the human, OIDC for CI, and an assumed role for the SIEM.
- Windows fixtures come from an isolated lab domain and contain lab-private addresses and account names only. AWS fixtures are redacted before they are written: IP addresses, location, account IDs, user names and key IDs are replaced with stand-ins. The export script reads credentials from the environment and the repo ignores `.env`, keys and certificates.