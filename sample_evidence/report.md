# Control evidence report

As of 2026-12-23. 10 controls tested, 10 failed, 32 exceptions.

| Control | Title | Severity | Frameworks | Tested | Exceptions | Status |
|---|---|---|---|---|---|---|
| IAM-01 | Active Okta users have MFA | high | CSF PR.AA-03, SOC2 CC6.1 | 115 | 5 | FAIL |
| IAM-02 | Leavers have no active accounts | critical | CSF PR.AA-01, SOC2 CC6.2 | 8 | 4 | FAIL |
| IAM-03 | No Okta account unused for 90 days | medium | CSF PR.AA-01, SOC2 CC6.2 | 115 | 4 | FAIL |
| GWS-01 | Workspace users enrolled in 2-Step Verification | high | CSF PR.AA-03, SOC2 CC6.1 | 113 | 3 | FAIL |
| GWS-02 | Super admins have 2-Step Verification enforced | critical | CSF PR.AA-03, SOC2 CC6.1 | 4 | 1 | FAIL |
| GWS-03 | Third-party and AI apps with sensitive scopes are approved | high | CSF PR.AA-05, SOC2 CC9.2 | 31 | 3 | FAIL |
| GCP-01 | No public access or basic roles in GCP IAM | critical | CSF PR.AA-05, SOC2 CC6.3 | 11 | 3 | FAIL |
| GCP-02 | Service account keys rotated within 90 days | high | CSF PR.AA-01, SOC2 CC6.1 | 4 | 2 | FAIL |
| END-01 | Endpoints meet the security baseline | high | CSF PR.PS-01, SOC2 CC6.8 | 112 | 4 | FAIL |
| END-02 | EDR running and seen within 7 days | high | CSF DE.CM-09, SOC2 CC7.2 | 112 | 3 | FAIL |

## IAM-01 Active Okta users have MFA

| Subject | Reason | Evidence file |
|---|---|---|
| user008@example.com | no active MFA factor | okta_factors.json |
| user013@example.com | no active MFA factor | okta_factors.json |
| user047@example.com | no active MFA factor | okta_factors.json |
| user065@example.com | no active MFA factor | okta_factors.json |
| user075@example.com | no active MFA factor | okta_factors.json |

## IAM-02 Leavers have no active accounts

| Subject | Reason | Evidence file |
|---|---|---|
| user010@example.com | left 2026-11-25, Okta account still active | okta_users.json |
| user069@example.com | left 2026-10-25, Okta account still active | okta_users.json |
| user069@example.com | left 2026-10-25, Workspace account still active | workspace_users.json |
| user106@example.com | left 2026-12-14, Okta account still active | okta_users.json |

## IAM-03 No Okta account unused for 90 days

| Subject | Reason | Evidence file |
|---|---|---|
| user005@example.com | no sign-in for 240 days | okta_users.json |
| user012@example.com | no sign-in for 299 days | okta_users.json |
| user028@example.com | no sign-in for 232 days | okta_users.json |
| user056@example.com | no sign-in for 214 days | okta_users.json |

## GWS-01 Workspace users enrolled in 2-Step Verification

| Subject | Reason | Evidence file |
|---|---|---|
| user009@example.com | not enrolled in 2-Step Verification | workspace_users.json |
| user031@example.com | not enrolled in 2-Step Verification | workspace_users.json |
| user054@example.com | not enrolled in 2-Step Verification | workspace_users.json |

## GWS-02 Super admins have 2-Step Verification enforced

| Subject | Reason | Evidence file |
|---|---|---|
| user055@example.com | super admin without enforced 2-Step Verification | workspace_users.json |

## GWS-03 Third-party and AI apps with sensitive scopes are approved

| Subject | Reason | Evidence file |
|---|---|---|
| user016@example.com | unapproved app 'AI Meeting Notes' holds: drive, gmail.readonly | workspace_tokens.json |
| user029@example.com | unapproved app 'AI Meeting Notes' holds: drive, gmail.readonly | workspace_tokens.json |
| user073@example.com | unapproved app 'AI Meeting Notes' holds: drive, gmail.readonly | workspace_tokens.json |

## GCP-01 No public access or basic roles in GCP IAM

| Subject | Reason | Evidence file |
|---|---|---|
| user001@example.com | holds basic role roles/owner | gcp_iam_policy.json |
| legacy-deploy@demo-project.iam.gserviceaccount.com | holds basic role roles/editor | gcp_iam_policy.json |
| allUsers | public access through roles/storage.objectViewer | gcp_iam_policy.json |

## GCP-02 Service account keys rotated within 90 days

| Subject | Reason | Evidence file |
|---|---|---|
| legacy-deploy@demo-project.iam.gserviceaccount.com | key key-legacy-deploy is 400 days old | gcp_sa_keys.json |
| backup@demo-project.iam.gserviceaccount.com | key key-backup is 120 days old | gcp_sa_keys.json |

## END-01 Endpoints meet the security baseline

| Subject | Reason | Evidence file |
|---|---|---|
| mac-081 | off or unknown: firewall | endpoints.json |
| mac-093 | off or unknown: disk encryption | endpoints.json |
| mac-097 | off or unknown: disk encryption | endpoints.json |
| mac-110 | off or unknown: disk encryption | endpoints.json |

## END-02 EDR running and seen within 7 days

| Subject | Reason | Evidence file |
|---|---|---|
| mac-074 | EDR last check-in: 20 days ago | endpoints.json |
| mac-091 | EDR last check-in: 20 days ago | endpoints.json |
| mac-118 | EDR agent not running | endpoints.json |
