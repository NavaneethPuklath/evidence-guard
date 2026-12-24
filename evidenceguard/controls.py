"""Control checks. Each one returns the population it tested and the exceptions it found."""

from dataclasses import asdict, dataclass, field
from datetime import timedelta

from .sources import parse_time

INACTIVE_DAYS = 90
KEY_MAX_AGE_DAYS = 90
EDR_CHECKIN_DAYS = 7
BASIC_ROLES = {"roles/owner", "roles/editor"}
PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
SENSITIVE_SCOPES = (
    "https://mail.google.com/",
    "https://www.googleapis.com/auth/gmail",
    "https://www.googleapis.com/auth/drive",
    "https://www.googleapis.com/auth/admin",
    "https://www.googleapis.com/auth/cloud-platform",
)
# Scopes that share a sensitive prefix but only reach files the user opens with the app.
NARROW_SCOPES = {"https://www.googleapis.com/auth/drive.file"}


@dataclass
class Result:
    id: str
    title: str
    severity: str
    frameworks: list
    tested: int
    exceptions: list = field(default_factory=list)

    @property
    def status(self):
        if self.tested == 0:
            return "NO_DATA"
        return "FAIL" if self.exceptions else "PASS"

    def to_dict(self):
        return {**asdict(self), "status": self.status}


def _exc(subject, reason, source):
    return {"subject": subject, "reason": reason, "source": source}


def _okta_active(data):
    return [u for u in data["okta_users"] if u["status"] == "ACTIVE"]


def _workspace_active(data):
    return [u for u in data["workspace_users"] if not u.get("suspended")]


def okta_mfa(data, as_of):
    users = _okta_active(data)
    out = []
    for user in users:
        factors = data["okta_factors"].get(user["id"], [])
        if not any(f.get("status") == "ACTIVE" for f in factors):
            out.append(_exc(user["profile"]["login"], "no active MFA factor", "okta_factors.json"))
    return len(users), out


def leavers(data, as_of):
    gone = {
        r["email"].lower(): r["end_date"]
        for r in data["hr_roster"]
        if r["status"].lower() == "terminated" and parse_time(r["end_date"]) <= as_of
    }
    okta = {u["profile"]["login"].lower() for u in _okta_active(data)}
    workspace = {u["primaryEmail"].lower() for u in _workspace_active(data)}
    out = []
    for email, end in sorted(gone.items()):
        if email in okta:
            out.append(_exc(email, f"left {end}, Okta account still active", "okta_users.json"))
        if email in workspace:
            out.append(_exc(email, f"left {end}, Workspace account still active", "workspace_users.json"))
    return len(gone), out


def okta_inactive(data, as_of):
    users = _okta_active(data)
    cutoff = as_of - timedelta(days=INACTIVE_DAYS)
    out = []
    for user in users:
        # Never signed in: judge the account by its creation date instead.
        last = parse_time(user.get("lastLogin")) or parse_time(user["created"])
        if last < cutoff:
            out.append(_exc(user["profile"]["login"], f"no sign-in for {(as_of - last).days} days", "okta_users.json"))
    return len(users), out


def workspace_2sv(data, as_of):
    users = _workspace_active(data)
    out = [
        _exc(u["primaryEmail"], "not enrolled in 2-Step Verification", "workspace_users.json")
        for u in users if not u.get("isEnrolledIn2Sv")
    ]
    return len(users), out


def workspace_admins(data, as_of):
    admins = [u for u in _workspace_active(data) if u.get("isAdmin")]
    out = [
        _exc(u["primaryEmail"], "super admin without enforced 2-Step Verification", "workspace_users.json")
        for u in admins if not u.get("isEnforcedIn2Sv")
    ]
    return len(admins), out


def oauth_apps(data, as_of):
    approved = set(data["approved_apps"])
    out = []
    for grant in data["workspace_tokens"]:
        risky = [s for s in grant["scopes"] if s.startswith(SENSITIVE_SCOPES) and s not in NARROW_SCOPES]
        if risky and grant["clientId"] not in approved:
            names = ", ".join(s.rstrip("/").rsplit("/", 1)[-1] for s in risky)
            out.append(_exc(grant["userKey"], f"unapproved app '{grant['displayText']}' holds: {names}", "workspace_tokens.json"))
    return len(data["workspace_tokens"]), out


def gcp_roles(data, as_of):
    tested, out = 0, []
    for binding in data["gcp_iam_policy"]["bindings"]:
        for member in binding["members"]:
            tested += 1
            if member in PUBLIC_MEMBERS:
                out.append(_exc(member, f"public access through {binding['role']}", "gcp_iam_policy.json"))
            elif binding["role"] in BASIC_ROLES:
                out.append(_exc(member.split(":", 1)[-1], f"holds basic role {binding['role']}", "gcp_iam_policy.json"))
    return tested, out


def gcp_keys(data, as_of):
    keys = [k for k in data["gcp_sa_keys"] if k["keyType"] == "USER_MANAGED" and not k.get("disabled")]
    out = []
    for key in keys:
        age = (as_of - parse_time(key["validAfterTime"])).days
        if age > KEY_MAX_AGE_DAYS:
            # projects/{p}/serviceAccounts/{email}/keys/{id}
            parts = key["name"].split("/")
            out.append(_exc(parts[3], f"key {parts[5]} is {age} days old", "gcp_sa_keys.json"))
    return len(keys), out


def endpoint_baseline(data, as_of):
    checks = {"disk_encryption": "disk encryption", "firewall": "firewall", "system_integrity": "system integrity protection"}
    out = []
    for host in data["endpoints"]:
        # Only an explicit true passes: unknown is not evidence of a working control.
        bad = [label for key, label in checks.items() if host.get(key) is not True]
        if bad:
            out.append(_exc(host["hostname"], "off or unknown: " + ", ".join(bad), "endpoints.json"))
    return len(data["endpoints"]), out


def endpoint_edr(data, as_of):
    out = []
    for host in data["endpoints"]:
        seen = parse_time(host.get("edr_last_seen"))
        if not host.get("edr_running"):
            out.append(_exc(host["hostname"], "EDR agent not running", "endpoints.json"))
        elif seen is None or as_of - seen > timedelta(days=EDR_CHECKIN_DAYS):
            days = "never" if seen is None else f"{(as_of - seen).days} days ago"
            out.append(_exc(host["hostname"], f"EDR last check-in: {days}", "endpoints.json"))
    return len(data["endpoints"]), out


# id, title, severity, frameworks (NIST CSF 2.0 and SOC 2 common criteria), check
CONTROLS = [
    ("IAM-01", "Active Okta users have MFA", "high", ["CSF PR.AA-03", "SOC2 CC6.1"], okta_mfa),
    ("IAM-02", "Leavers have no active accounts", "critical", ["CSF PR.AA-01", "SOC2 CC6.2"], leavers),
    ("IAM-03", f"No Okta account unused for {INACTIVE_DAYS} days", "medium", ["CSF PR.AA-01", "SOC2 CC6.2"], okta_inactive),
    ("GWS-01", "Workspace users enrolled in 2-Step Verification", "high", ["CSF PR.AA-03", "SOC2 CC6.1"], workspace_2sv),
    ("GWS-02", "Super admins have 2-Step Verification enforced", "critical", ["CSF PR.AA-03", "SOC2 CC6.1"], workspace_admins),
    ("GWS-03", "Third-party and AI apps with sensitive scopes are approved", "high", ["CSF PR.AA-05", "SOC2 CC9.2"], oauth_apps),
    ("GCP-01", "No public access or basic roles in GCP IAM", "critical", ["CSF PR.AA-05", "SOC2 CC6.3"], gcp_roles),
    ("GCP-02", f"Service account keys rotated within {KEY_MAX_AGE_DAYS} days", "high", ["CSF PR.AA-01", "SOC2 CC6.1"], gcp_keys),
    ("END-01", "Endpoints meet the security baseline", "high", ["CSF PR.PS-01", "SOC2 CC6.8"], endpoint_baseline),
    ("END-02", f"EDR running and seen within {EDR_CHECKIN_DAYS} days", "high", ["CSF DE.CM-09", "SOC2 CC7.2"], endpoint_edr),
]


def run_all(data, as_of):
    results = []
    for cid, title, severity, frameworks, check in CONTROLS:
        tested, exceptions = check(data, as_of)
        results.append(Result(cid, title, severity, frameworks, tested, exceptions))
    return results
