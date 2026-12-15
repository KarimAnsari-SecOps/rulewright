"""Import every MCP server in this directory and print the tools it exposes.

Used by CI as a smoke test (a syntax error or a missing dependency fails the build) and by humans
to see the tool surface without starting a client:  uv run servers/list_tools.py
"""
from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVERS = sorted(p for p in HERE.glob("*_server.py"))


async def main() -> int:
    failures = 0
    for path in SERVERS:
        spec = importlib.util.spec_from_file_location(path.stem, path)
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
            tools = await module.server.list_tools()
        except Exception as e:  # noqa: BLE001 - report and keep going
            print(f"FAIL  {path.name}: {type(e).__name__}: {e}")
            failures += 1
            continue
        print(f"ok    {path.name} ({module.server.name}): {len(tools)} tool(s)")
        for t in tools:
            ro = t.annotations.read_only_hint if t.annotations else None
            print(f"        {t.name:20s} read_only={ro}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
