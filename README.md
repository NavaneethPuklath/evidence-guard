# EvidenceGuard

[![tests](https://github.com/NavaneethPuklath/evidence-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/NavaneethPuklath/evidence-guard/actions/workflows/tests.yml)

EvidenceGuard automates evidence gathering for security audits. It reads exports from Okta, Google Workspace, GCP IAM and endpoint tooling, tests 10 controls, and writes an evidence package an auditor can verify. A Claude agent can then triage the failures, but only through tools a policy allows, and a person approves every ticket it drafts.

Python 3.10+ and Bash. The checks have **no third-party dependencies**; only the agent needs the Anthropic SDK.

> **All data in this repository is synthetic.** The checks read exported files. EvidenceGuard does not connect to a live Okta, Google or EDR tenant, and it has not been run against one.

## Controls

| ID | Control | Severity | NIST CSF 2.0 | SOC 2 |
|---|---|---|---|---|
| IAM-01 | Active Okta users have MFA | high | PR.AA-03 | CC6.1 |
| IAM-02 | Leavers have no active Okta or Workspace account | critical | PR.AA-01 | CC6.2 |
| IAM-03 | No Okta account unused for 90 days | medium | PR.AA-01 | CC6.2 |
| GWS-01 | Workspace users enrolled in 2-Step Verification | high | PR.AA-03 | CC6.1 |
| GWS-02 | Super admins have 2-Step Verification enforced | critical | PR.AA-03 | CC6.1 |
| GWS-03 | Third-party and AI apps with sensitive OAuth scopes are approved | high | PR.AA-05 | CC9.2 |
| GCP-01 | No public access or basic roles (owner, editor) in GCP IAM | critical | PR.AA-05 | CC6.3 |
| GCP-02 | Service account keys rotated within 90 days | high | PR.AA-01 | CC6.1 |
| END-01 | Disk encryption, firewall and system integrity protection on | high | PR.PS-01 | CC6.8 |
| END-02 | EDR running and seen within 7 days | high | DE.CM-09 | CC7.2 |

The framework mappings are my own reading and should be checked against your control set. Unknown never passes: a posture value that could not be read is an exception, a missing source file stops the run, and a control with nothing to test reports `NO_DATA`.

## Quick start

```bash
git clone https://github.com/NavaneethPuklath/evidence-guard.git
cd evidence-guard

# 1. Synthetic exports with planted failures
python3 -m evidenceguard generate --out exports --as-of 2026-12-23

# 2. Test the controls and write the evidence package
python3 -m evidenceguard collect exports --out evidence/2026-12 --as-of 2026-12-23

# 3. Later: prove nothing changed
python3 -m evidenceguard verify evidence/2026-12 --manifest-hash <hash printed by collect>
```

`collect --fail-on critical` exits with code 2 when a critical control fails, for scheduled jobs.

On the bundled sample (120 people, 112 endpoints) it finds 32 exceptions, exactly the ones the generator planted, with no false positives. The tests repeat that check on 20 other random data sets. This shows the rules do what they say on synthetic data. It is not a real-world accuracy claim. See [`sample_evidence/report.md`](sample_evidence/report.md).

## The evidence package

`raw/` holds the untouched inputs, next to `results.json`, `report.md` and `manifest.json` with a SHA-256 for every file. Someone who can edit the package can also rewrite the manifest, so `collect` prints the manifest's own hash. Store that hash somewhere else and pass it to `verify`.

## The triage agent

```bash
pip install anthropic
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
python3 -m evidenceguard triage evidence/2026-12
python3 -m evidenceguard check-log agent_audit.jsonl
```

The model is treated as untrusted. Limits are enforced in code ([`policy.py`](evidenceguard/policy.py)), not in the prompt:

| Risk | Safeguard |
|---|---|
| The agent tries something it should not | Default deny. Three read-only tools are allowed, and any tool not in the policy is refused. |
| The agent acts without oversight | `draft_ticket` needs a person's approval each time. It writes a local Markdown file and calls no other system. |
| Text in the data carries instructions (prompt injection) | Tool results cannot change the policy. A test plays a model that obeys an injected app name, and the call is denied. |
| Personal data reaches the model | Email addresses are replaced with aliases such as `ID-001` before anything is sent, and restored locally. Hostnames are sent as they are. |
| The agent loops | Limits on turns and tool calls. |
| Nobody can tell what it did | Every decision goes to a hash-chained log. `check-log` finds edited, removed or reordered entries, but not entries cut from the end. |

The agent uses `claude-opus-5-6`. If a safety classifier declines a request, the API may retry it on another Claude model.

The tests drive the agent with a scripted stand-in for the model, so they cover the gate and the loop, not the quality of Claude's triage.

## Endpoint collector

[`collectors/macos_posture.sh`](collectors/macos_posture.sh) prints one Mac's posture as JSON: FileVault, firewall, System Integrity Protection, Gatekeeper and whether a named EDR process is running. It is read-only and needs no `sudo`.

```bash
collectors/macos_posture.sh falcond
```

## Input files

| File | Shape |
|---|---|
| `okta_users.json` | Okta `GET /api/v1/users` |
| `okta_factors.json` | User ID mapped to Okta `GET /api/v1/users/{id}/factors` |
| `workspace_users.json` | Admin SDK Directory API `users.list`, the `users` array |
| `workspace_tokens.json` | Admin SDK Directory API `tokens.list` items, for all users |
| `gcp_iam_policy.json` | `gcloud projects get-iam-policy PROJECT --format=json` |
| `gcp_sa_keys.json` | `gcloud iam service-accounts keys list --format=json`, for all accounts |
| `endpoints.json` | List of collector output, or the same fields from an MDM or EDR export |
| `hr_roster.csv` | `email,status,end_date` with status `active` or `terminated` |
| `approved_apps.json` | List of approved OAuth client IDs |

## Tests

```bash
python3 -m unittest discover -s tests -v
```

35 tests cover the controls, evidence tampering, the policy gate, the agent loop and the CLI. GitHub Actions runs them on Python 3.10, 3.12 and 3.13, and runs the collector on macOS.

Built with [Claude Code](https://claude.com/claude-code).

## License

MIT
