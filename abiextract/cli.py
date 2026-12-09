"""Command line entry point for abiextract."""

import argparse
import json
import sys

from .core import ExtractorError, load_abi
from .store import export_csv, open_store, save_entries, select_entries


def build_parser():
    parser = argparse.ArgumentParser(
        prog="abiextract",
        description="Extract function selectors and event topics from an ABI JSON file.",
    )
    parser.add_argument("abi", help="path to the ABI JSON document")
    parser.add_argument("--selectors", action="store_true", help="print function selectors only")
    parser.add_argument("--events", action="store_true", help="print event topics only")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of aligned text")
    parser.add_argument("--count", action="store_true", help="print the number of selected entries")
    parser.add_argument("--db", metavar="PATH", help="persist results to a SQLite database")
    parser.add_argument("--csv", metavar="PATH", help="write the selected rows to a CSV file")
    return parser


def _wanted(record, args):
    if args.selectors and record["kind"] != "function":
        return False
    if args.events and record["kind"] != "event":
        return False
    return True


def render_text(records):
    """Render records as fixed-width lines keyed by selector or topic."""
    lines = []
    for record in records:
        if record["kind"] == "function":
            lines.append(record["selector"] + "  " + record["signature"])
        elif record["kind"] == "event":
            lines.append(record["topic"] + "  " + record["signature"])
        else:
            lines.append("error       " + record["signature"])
    return "\n".join(lines)


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        records = load_abi(args.abi)
    except (ExtractorError, OSError) as exc:
        print("abiextract: " + str(exc), file=sys.stderr)
        return 2
    selected = [record for record in records if _wanted(record, args)]
    if args.db:
        connection = open_store(args.db)
        try:
            save_entries(connection, args.abi, records)
            if args.csv:
                export_csv(select_entries(connection), args.csv)
        finally:
            connection.close()
    elif args.csv:
        export_csv(selected, args.csv)
    if args.count:
        print(str(len(selected)) + " entries")
    if args.json:
        print(json.dumps(selected, indent=2))
    elif selected and not args.count:
        print(render_text(selected))
    return 0
