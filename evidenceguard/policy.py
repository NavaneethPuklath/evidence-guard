"""What the agent may do. The gate runs in code, so no prompt or data can talk it out of a decision."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ALLOW, APPROVAL, DENY = "allow", "needs_approval", "deny"
DEFAULT_POLICY = {
    "max_tool_calls": 40,
    "tools": {
        "list_controls": ALLOW,
        "get_exceptions": ALLOW,
        "lookup_subject": ALLOW,
        "draft_ticket": APPROVAL,
    },
}


class Gate:
    """Default deny: a tool that is not listed, or has an unknown rule, is refused."""

    def __init__(self, policy=None):
        self.policy = policy or DEFAULT_POLICY
        self.calls = 0

    def decide(self, tool):
        self.calls += 1
        if self.calls > self.policy.get("max_tool_calls", 0):
            return DENY, "tool call limit reached"
        rule = self.policy.get("tools", {}).get(tool)
        if rule in (ALLOW, APPROVAL):
            return rule, f"policy rule: {rule}"
        return DENY, "tool is not allowed by policy"


class AuditLog:
    """Append-only JSON Lines log. Each entry holds the hash of the one before it."""

    def __init__(self, path):
        self.path = Path(path)
        self.last = "0" * 64
        if self.path.exists():
            problem = check_log(self.path)
            if problem:
                raise ValueError(f"audit log is damaged: {problem}")
            lines = self.path.read_text(encoding="utf-8").splitlines()
            if lines:
                self.last = json.loads(lines[-1])["hash"]

    def write(self, event, **fields):
        entry = {"time": datetime.now(timezone.utc).isoformat(), "event": event, **fields, "prev": self.last}
        self.last = _digest(entry)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({**entry, "hash": self.last}, sort_keys=True) + "\n")


def _digest(entry):
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


def check_log(path):
    """Return a description of the first broken entry, or None when the chain is intact."""
    prev = "0" * 64
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        try:
            entry = json.loads(line)
            stored = entry.pop("hash")
        except (json.JSONDecodeError, KeyError, AttributeError):
            return f"line {number} is not a valid entry"
        if entry.get("prev") != prev or _digest(entry) != stored:
            return f"line {number} was changed, removed or reordered"
        prev = stored
    return None
