"""Synthetic data with known control failures, so the checks can be measured against the truth."""

import csv
import json
import random
from datetime import timedelta
from pathlib import Path

DOMAIN = "example.com"
PROJECT = "demo-project"
DRIVE = "https://www.googleapis.com/auth/drive"
GMAIL = "https://www.googleapis.com/auth/gmail.readonly"
PROFILE = "https://www.googleapis.com/auth/userinfo.email"


def _ts(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def generate(out_dir, as_of, people=120, seed=7):
    """Write one file per source plus expected.json: control id -> subjects that must be flagged."""
    if people < 40:
        raise ValueError("people must be at least 40")
    rng = random.Random(seed)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    emails = [f"user{n:03d}@{DOMAIN}" for n in range(1, people + 1)]
    pool = emails[:]
    rng.shuffle(pool)

    def take(count):
        return {pool.pop() for _ in range(count)}

    left_clean, left_okta, left_both = take(5), take(2), take(1)
    no_mfa, inactive, no_2sv = take(5), take(4), take(3)
    admins = take(4)
    weak_admin = sorted(admins)[0]
    bad_app, bad_host, stale_edr, dead_edr = take(3), take(4), take(2), take(1)
    gone = left_clean | left_okta | left_both

    roster, okta, factors, workspace, endpoints = [], [], {}, [], []
    for n, email in enumerate(emails, 1):
        ended = as_of - timedelta(days=rng.randint(5, 60))
        roster.append({"email": email, "status": "terminated" if email in gone else "active",
                       "end_date": ended.date().isoformat() if email in gone else ""})
        okta_on = email not in left_clean
        last = as_of - timedelta(days=rng.randint(100, 300) if email in inactive else rng.randint(0, 45))
        uid = f"00u{n:06d}"
        okta.append({"id": uid, "status": "ACTIVE" if okta_on else "DEPROVISIONED",
                     "created": _ts(as_of - timedelta(days=rng.randint(320, 1500))),
                     "lastLogin": _ts(last), "profile": {"login": email, "email": email}})
        factors[uid] = [] if email in no_mfa else [
            {"id": f"mfa{n:06d}", "factorType": rng.choice(["webauthn", "push"]), "provider": "OKTA", "status": "ACTIVE"}]
        workspace.append({"primaryEmail": email, "isAdmin": email in admins,
                          "isEnrolledIn2Sv": email not in no_2sv,
                          "isEnforcedIn2Sv": email not in no_2sv and email != weak_admin,
                          "suspended": email in left_clean | left_okta, "lastLoginTime": _ts(last)})
        if email in gone:
            continue
        host = {"hostname": f"mac-{n:03d}", "owner": email, "platform": "macOS", "disk_encryption": True,
                "firewall": True, "system_integrity": True, "edr_running": email not in dead_edr,
                "edr_last_seen": _ts(as_of - timedelta(days=20 if email in stale_edr else 0, hours=rng.randint(1, 20)))}
        if email in bad_host:
            host[rng.choice(["disk_encryption", "firewall"])] = False
        endpoints.append(host)

    staff = [e for e in emails if e not in gone]
    tokens = [{"userKey": e, "clientId": "approved-calendar.apps.example", "displayText": "Calendar Helper",
               "scopes": [PROFILE, DRIVE]} for e in rng.sample(staff, 20)]
    tokens += [{"userKey": e, "clientId": "ai-notes.apps.example", "displayText": "AI Meeting Notes",
                "scopes": [PROFILE, DRIVE, GMAIL]} for e in sorted(bad_app)]
    tokens += [{"userKey": e, "clientId": "poll-maker.apps.example", "displayText": "Poll Maker",
                "scopes": [PROFILE]} for e in rng.sample(staff, 8)]

    def account(name):
        return f"{name}@{PROJECT}.iam.gserviceaccount.com"

    owner = staff[0]
    policy = {"version": 3, "bindings": [
        {"role": "roles/owner", "members": [f"user:{owner}"]},
        {"role": "roles/editor", "members": [f"serviceAccount:{account('legacy-deploy')}"]},
        {"role": "roles/storage.objectViewer", "members": ["allUsers", f"user:{staff[1]}"]},
        {"role": "roles/logging.viewer", "members": [f"user:{e}" for e in staff[2:8]]},
        {"role": "roles/run.invoker", "members": [f"serviceAccount:{account('scheduler')}"]},
    ]}
    key_ages = {"legacy-deploy": 400, "backup": 120, "scheduler": 30, "metrics": 12}
    keys = [{"name": f"projects/{PROJECT}/serviceAccounts/{account(name)}/keys/key-{name}",
             "keyType": "USER_MANAGED", "validAfterTime": _ts(as_of - timedelta(days=age))}
            for name, age in key_ages.items()]
    keys.append({"name": f"projects/{PROJECT}/serviceAccounts/{account('scheduler')}/keys/google-1",
                 "keyType": "SYSTEM_MANAGED", "validAfterTime": _ts(as_of - timedelta(days=500))})

    host_of = {h["owner"]: h["hostname"] for h in endpoints}
    expected = {
        "IAM-01": no_mfa, "IAM-02": left_okta | left_both, "IAM-03": inactive, "GWS-01": no_2sv,
        "GWS-02": {weak_admin}, "GWS-03": bad_app, "GCP-01": {owner, account("legacy-deploy"), "allUsers"},
        "GCP-02": {account("legacy-deploy"), account("backup")},
        "END-01": {host_of[e] for e in bad_host}, "END-02": {host_of[e] for e in stale_edr | dead_edr},
    }
    documents = {
        "okta_users": okta, "okta_factors": factors, "workspace_users": workspace, "workspace_tokens": tokens,
        "gcp_iam_policy": policy, "gcp_sa_keys": keys, "endpoints": endpoints,
        "approved_apps": ["approved-calendar.apps.example"],
        "expected": {k: sorted(v) for k, v in expected.items()},
    }
    for name, content in documents.items():
        (out / f"{name}.json").write_text(json.dumps(content, indent=1) + "\n", encoding="utf-8")
    with (out / "hr_roster.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, ["email", "status", "end_date"], lineterminator="\n")
        writer.writeheader()
        writer.writerows(roster)
