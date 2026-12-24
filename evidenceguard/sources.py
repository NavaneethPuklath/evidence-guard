"""Load the exported JSON/CSV files. Shapes follow the public API responses of each product."""

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

# file name -> what it is (see README for the API call each one comes from)
FILES = {
    "hr_roster.csv": "HR roster",
    "okta_users.json": "Okta users",
    "okta_factors.json": "Okta MFA factors by user id",
    "workspace_users.json": "Google Workspace users",
    "workspace_tokens.json": "Google Workspace third-party OAuth grants",
    "gcp_iam_policy.json": "GCP project IAM policy",
    "gcp_sa_keys.json": "GCP service account keys",
    "endpoints.json": "Endpoint posture and EDR status",
    "approved_apps.json": "Approved third-party OAuth client IDs",
}


class SourceError(ValueError):
    """An input file is missing or malformed."""


def parse_time(value):
    """ISO 8601 text to an aware UTC datetime, or None when empty."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError) as exc:
        raise SourceError(f"bad timestamp: {value!r}") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def load(folder):
    """Read every source file. A missing file is an error: a silent gap would look like a pass."""
    folder = Path(folder)
    data = {}
    for name in FILES:
        path = folder / name
        if not path.is_file():
            raise SourceError(f"missing source file: {name}")
        try:
            if name.endswith(".csv"):
                with path.open(newline="", encoding="utf-8") as handle:
                    content = list(csv.DictReader(handle))
            else:
                content = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise SourceError(f"{name}: {exc}") from exc
        data[path.stem] = content
    return data
