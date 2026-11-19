"""Print the peak concurrent tunnels per completed UTC minute.

Reads only the persisted minute summaries, so it reports what the web page
reports and works on a stopped database as well: peaks saved before a restart
remain readable, while minutes that were never fully collected stay missing.

Examples::

    python -m app.concurrency_report                  # last 24 h, table
    python -m app.concurrency_report --hours 6 --json
    APP_DB_PATH=data/proxy.db python -m app.concurrency_report --only-data
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

from .concurrency import build_concurrency_report
from .storage import Storage


async def _load(db_path: str, hours: int) -> dict:
    storage = Storage(db_path)
    await storage.open()
    try:
        return await build_concurrency_report(storage, hours=hours)
    finally:
        await storage.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=os.environ.get("APP_DB_PATH", "data/proxy.db"))
    parser.add_argument("--hours", type=int, default=24, choices=range(1, 25))
    parser.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    parser.add_argument(
        "--only-data",
        action="store_true",
        help="only print minutes that have a saved peak",
    )
    args = parser.parse_args(argv)

    report = asyncio.run(_load(args.db, args.hours))
    if args.json:
        json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0

    print(f"窗口 {report['window_start_utc']} → {report['window_end_utc']} (UTC，每行一分钟)")
    for item in report["items"]:
        if args.only_data and item["status"] != "ok":
            continue
        if item["status"] == "ok":
            print(f"{item['minute_start_utc']}  peak={item['peak']}")
        else:
            print(f"{item['minute_start_utc']}  缺测（未完整采集或未保存）")
    summary = report["summary"]
    print(
        f"\n共 {summary['minutes']} 分钟：已记录 {summary['recorded_minutes']}，"
        f"缺测 {summary['missing_minutes']}，非零 {summary['nonzero_minutes']}，"
        f"峰值 {summary['max_peak']} @ {summary['max_peak_minute_utc']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
