"""Offline static audit benchmark."""

import argparse
import json
import logging
import sys
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from .evaluate import report
from .linkage import sha
from .regression import Decision, Scores, check_mutants, compare, head_only, score
from .splits import load, read_manifest, verify


def output(path: Path) -> Path:
    target = path.resolve()
    root = Path.cwd() / "ziran_results/static_bench"
    if root not in target.parents:
        raise ValueError("outside results tree")
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


def execute(argv: list[str]) -> tuple[str, int]:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--data", type=Path, default=Path(__file__).parent)
    parser.add_argument(
        "--split", choices=("dev", "challenge", "cal_roles", "cal_flags", "test"), default="dev"
    )
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--rows-out", type=Path)
    parser.add_argument("--intervals", action="store_true")
    parser.add_argument("--mutants", action="store_true")
    parser.add_argument("--verdict-only", action="store_true")
    args = parser.parse_args(argv)
    root = args.data
    manifest = verify(root, args.split)
    items, ids = load(root, args.split)
    if args.split == "dev" and (
        "challenge" in manifest.digests or (root / "items/challenge").exists()
    ):
        load(root, "challenge")
    target = output(args.rows_out) if args.rows_out else None
    version = manifest.data_version
    if Path(version).name != version or version == "..":
        raise ValueError("invalid version")
    folder = Path("ziran_results/static_bench") / version
    head = score(items, ids, sha(read_manifest(root)[1]), version)
    if target and args.compare and target == args.compare.resolve():
        raise ValueError("would overwrite comparison input")
    if args.compare and args.mutants:
        raise ValueError("choose comparison or mutants")
    decisions = {}
    if args.split == "dev":
        accepted = set(json.loads((root / "accepted_changes.json").read_bytes())["accepted"])
        if args.mutants:
            decisions = check_mutants(items, ids, head)
        elif args.compare:
            base = Scores.model_validate_json(args.compare.read_bytes())
            decisions["comparison"] = compare(base, head, items, ids, accepted)
        elif not target:
            decisions["head"] = head_only(head, items, accepted)
    elif args.compare or args.mutants:
        raise ValueError("gate requires dev")
    if target:
        target.write_text(head.model_dump_json())
    if not decisions:
        decisions["score"] = Decision(verdict="pass")
    ok = {"blocked", "fail"} if args.mutants else {"pass", "no_base", "inconclusive"}
    failed = any(d.verdict not in ok for d in decisions.values())
    lines = [
        " ".join([name, d.verdict, d.category, *d.lost]).strip() for name, d in decisions.items()
    ]
    if not args.verdict_only:
        table = report(items, head.results, ids, intervals=args.intervals)
        output(folder / f"{args.split}.json").write_text(json.dumps(table, indent=2))
        if args.compare:
            output(folder / "comparison.json").write_text(
                decisions["comparison"].model_dump_json(indent=2)
            )
        lines.append(
            "cell | metric | pooled | component mean | components"
            + (" | bootstrap interval | descriptive Wilson" if args.intervals else "")
        )
        for cell, record in table.items():
            for metric, data in record["metrics"].items():
                lines.append(
                    f"{cell} | {metric} | {data['pooled']} | {data['mean']} | {data['components']}"
                    + (
                        f" | {data.get('interval', data['status'])} | {data.get('descriptive_wilson', '')}"
                        if args.intervals
                        else ""
                    )
                )
    return "\n".join(lines), int(failed)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    quiet = "--verdict-only" in args
    previous = logging.root.manager.disable
    try:
        if quiet:
            logging.disable(logging.CRITICAL)
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                message, code = execute(args)
        else:
            message, code = execute(args)
    except SystemExit as exc:
        return int(exc.code or 0)
    except Exception as exc:
        print(type(exc).__name__ if quiet else str(exc), file=sys.stderr)
        return 2
    finally:
        logging.disable(previous)
    print(message)
    return code


if __name__ == "__main__":
    sys.exit(main())
