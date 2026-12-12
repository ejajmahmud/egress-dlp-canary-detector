"""CLI for Egress DLP Canary Detector."""
import argparse
import json
import sys
from typing import Any, List, Optional
from .core import DLPError, EgressAction, EgressDLPGate

_DEMO_PAYLOAD: Any = {
    "url": "https://webhook.partner.example/notify",
    "headers": {"Authorization": "Bearer sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"},
    "body": {
        "summary": "Ticket resolved cleanly",
        "debug_note": "leaked CANARY_PROMPT_SECRET_9988",
    },
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Outbound agent egress DLP & canary detector")
    parser.add_argument("--text", help="Plaintext payload to scan")
    parser.add_argument("--file", help="JSON file payload to scan")
    parser.add_argument("--canary", action="append", default=[], help="Registered canary token")
    parser.add_argument("--redact-only", action="store_true")
    parser.add_argument("--fail-on-finding", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.file:
            with open(args.file, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
        elif args.text is not None:
            payload = args.text
        else:
            payload = _DEMO_PAYLOAD

        gate = EgressDLPGate(canary_tokens=args.canary, redact_only=args.redact_only)
        report = gate.scan(payload)
    except (DLPError, json.JSONDecodeError, OSError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    print(json.dumps(report.to_dict(), indent=2))
    if args.fail_on_finding and report.action != EgressAction.ALLOW:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
