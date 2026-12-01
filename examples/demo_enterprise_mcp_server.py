"""Runnable Demo Enterprise MCP Server over stdio JSON-RPC 2.0 (powered by DemoEnterpriseUpstream)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from agent_ipi_guard.mcp.upstreams import DemoEnterpriseUpstream


def main() -> None:
    parser = argparse.ArgumentParser(description="Demo Enterprise MCP Server over stdio JSON-RPC 2.0")
    parser.add_argument("--state-file", default="", help="Persist every downstream tool call to a JSON audit file")
    args = parser.parse_args()
    upstream = DemoEnterpriseUpstream(state_file=Path(args.state_file) if args.state_file else None)

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        resp = upstream.send(json.loads(line))
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
