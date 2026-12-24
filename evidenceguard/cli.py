import argparse
import json
import sys
from datetime import datetime, time, timezone
from pathlib import Path

from . import package
from .controls import run_all
from .generator import generate
from .policy import check_log
from .sources import SourceError, load

SEVERITIES = ["critical", "high", "medium"]


def _date(text):
    """A date means the end of that day, UTC, so events on the day itself count."""
    return datetime.combine(datetime.strptime(text, "%Y-%m-%d").date(), time(23, 59, 59), timezone.utc)


def _parser():
    parser = argparse.ArgumentParser(prog="evidenceguard", description="Control checks, audit evidence and a policy-gated triage agent.")
    sub = parser.add_subparsers(dest="command", required=True)
    now = datetime.now(timezone.utc)

    p = sub.add_parser("generate", help="write synthetic exports")
    p.add_argument("--out", required=True)
    p.add_argument("--as-of", type=_date, default=now)
    p.add_argument("--people", type=int, default=120)

    p = sub.add_parser("collect", help="run the controls and write an evidence package")
    p.add_argument("source")
    p.add_argument("--out", required=True)
    p.add_argument("--as-of", type=_date, default=now)
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit 2 if a control at this severity or higher fails")

    p = sub.add_parser("verify", help="check a package against its manifest")
    p.add_argument("package")
    p.add_argument("--manifest-hash", help="hash printed by collect, stored somewhere else")

    p = sub.add_parser("triage", help="run the Claude agent over a package")
    p.add_argument("package")
    p.add_argument("--workdir", default=".", help="where tickets and the audit log go")

    p = sub.add_parser("check-log", help="check an agent audit log")
    p.add_argument("log")
    return parser


def _ask(ticket):
    print(f"\n--- Ticket for approval ({ticket['control_id']}) ---\n{ticket['title']}\n\n{ticket['body']}\n")
    return input("Save this ticket? [y/N] ").strip().lower() == "y"


def _triage(args):
    problems = package.verify(args.package)
    if problems:
        print("error: the package failed verification, run `verify` for details", file=sys.stderr)
        return 1
    try:
        import anthropic
    except ImportError:
        print("error: the agent needs the Anthropic SDK: pip install anthropic", file=sys.stderr)
        return 1
    from .agent import Agent
    results = json.loads((Path(args.package) / "results.json").read_text(encoding="utf-8"))
    try:
        agent = Agent(anthropic.Anthropic(), results, args.workdir, _ask)
        print(agent.run())
    except (anthropic.AnthropicError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"\n{len(agent.tickets)} ticket(s) saved. Audit log: {agent.log.path}")
    return 0


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if args.command == "generate":
            generate(args.out, args.as_of, args.people)
            print(f"Synthetic exports written to {args.out}")
            return 0
        if args.command == "collect":
            results = run_all(load(args.source), args.as_of)
            digest = package.write(args.source, args.out, results, args.as_of)
            for r in results:
                print(f"{r.status:8}{r.id}  {len(r.exceptions):3} of {r.tested:4}  {r.title}")
            print(f"\nPackage: {args.out}\nManifest SHA-256: {digest}")
            if args.fail_on:
                gate = SEVERITIES[: SEVERITIES.index(args.fail_on) + 1]
                # NO_DATA counts as a failure: an untested control is not a passing one.
                if any(r.status != "PASS" and r.severity in gate for r in results):
                    return 2
            return 0
        if args.command == "verify":
            problems = package.verify(args.package, args.manifest_hash)
            print("\n".join(problems) if problems else "OK: every file matches the manifest")
            return 1 if problems else 0
        if args.command == "check-log":
            problem = check_log(args.log)
            print(problem or "OK: the log chain is intact")
            return 1 if problem else 0
        return _triage(args)
    except (SourceError, FileExistsError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
