"""Command line interface: ``nirnama scan`` and ``nirnama mask``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import TextIO, get_args

from . import __version__
from .detector import CONTEXT_CHARS, DEFAULT_ENTITIES, DEFAULT_MIN_SCORE, Entity, Finding, detect
from .masking import Style, apply, check_style, partial

KEY_VARIABLE = "NIRNAMA_KEY"
SKIPPED_DIRS = {"node_modules", "__pycache__"}


def main(argv: list[str] | None = None) -> int:
    """Run the CLI. Exit codes: 0 clean, 1 findings (scan only), 2 error."""
    args = _parser().parse_args(argv)
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            # Pass unknown bytes and line endings through untouched.
            stream.reconfigure(encoding="utf-8", errors="surrogateescape", newline="")
    try:
        code: int = args.run(args)
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 2
    except (OSError, ValueError) as error:
        print(f"nirnama: {_shown(args, str(error))}", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nirnama",
        description="Detect and mask Indonesian personal identifiers.",
    )
    parser.add_argument("--version", action="version", version=f"nirnama {__version__}")
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--entity",
        action="append",
        choices=[e.value for e in Entity],
        help="repeat to allow several; default: all except IP",
    )
    common.add_argument("--min-score", type=_score, default=DEFAULT_MIN_SCORE, metavar="0..1")

    scan = commands.add_parser(
        "scan", parents=[common], help="report identifiers; exits with 1 if any are found"
    )
    scan.add_argument(
        "paths", nargs="*", default=["-"], help="files or folders, names included; - is stdin"
    )
    scan.add_argument(
        "--format", choices=["text", "json"], default="text", help="json: one per line"
    )
    scan.add_argument(
        "--show-values", action="store_true", help="print full identifiers instead of masked ones"
    )
    scan.set_defaults(run=_scan)

    mask = commands.add_parser("mask", parents=[common], help="write a masked copy to stdout")
    mask.add_argument("path", nargs="?", default="-", help="file to read; - is stdin")
    mask.add_argument(
        "--style",
        choices=get_args(Style),
        default="label",
        help=f"hash reads its secret key from {KEY_VARIABLE}",
    )
    mask.set_defaults(run=_mask)
    return parser


def _score(value: str) -> float:
    score = float(value)
    if not 0 <= score <= 1:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return score


def _lines(
    stream: TextIO, entities: list[str] | None, min_score: float
) -> Iterator[tuple[str, list[Finding]]]:
    """Yield each line with its findings, using the previous line as context."""
    tail = ""
    for line in stream:
        found = detect(tail + line, entities=entities, min_score=min_score)
        offset = len(tail)
        yield (
            line,
            [
                Finding(f.entity, f.start - offset, f.end - offset, f.score, f.reason, f.value)
                for f in found
                if f.start >= offset
            ],
        )
        tail = line[-CONTEXT_CHARS:]


def _open(path: str) -> TextIO:
    return open(path, encoding="utf-8", errors="surrogateescape", newline="")


def _mask(args: argparse.Namespace) -> int:
    key = os.environ.get(KEY_VARIABLE, "").encode() or None
    if args.style == "hash" and key is None:
        raise ValueError(f"style 'hash' needs a secret key in {KEY_VARIABLE}")
    check_style(args.style, key)
    stream = sys.stdin if args.path == "-" else _open(args.path)
    with stream:
        for line, findings in _lines(stream, args.entity, args.min_score):
            sys.stdout.write(apply(line, findings, style=args.style, key=key))
    return 0


def _shown(args: argparse.Namespace, text: str) -> str:
    """Mask a path or an error message, which can itself contain identifiers."""
    if getattr(args, "show_values", False):
        return text
    # Mask at least what is masked by default, even if --entity asks for less.
    entities = DEFAULT_ENTITIES | {Entity(item) for item in args.entity or ()}
    min_score = min(args.min_score, DEFAULT_MIN_SCORE)
    return apply(text, detect(text, entities=entities, min_score=min_score), style="partial")


def _name_findings(
    args: argparse.Namespace, path: str, root: str, seen: set[tuple[str, int]]
) -> Iterator[tuple[str, Finding]]:
    """Yield findings in file and folder names, each folder once.

    The folders above the scanned path are the user's own choice and are left out.
    """
    inside = os.path.basename(path) if path == root else os.path.relpath(path, root)
    first = len(path) - len(inside)
    for finding in detect(path, entities=args.entity, min_score=args.min_score):
        if finding.start < first:
            continue
        ends = (path.find(sep, finding.end) for sep in (os.sep, os.altsep) if sep)
        name = path[: min((end for end in ends if end >= 0), default=len(path))]
        if (name, finding.start) not in seen:
            seen.add((name, finding.start))
            yield name, finding


def _scan(args: argparse.Namespace) -> int:
    count = 0
    failed = False
    seen: set[tuple[str, int]] = set()
    for path, root in _files(args.paths):
        if path != "-":
            for name, finding in _name_findings(args, path, root, seen):
                count += 1
                _report(args, name, None, finding)
        try:
            if path != "-" and _is_binary(path):
                print(f"nirnama: skipped binary file {_shown(args, path)}", file=sys.stderr)
                continue
            stream = sys.stdin if path == "-" else _open(path)
            with stream:
                for number, (line, findings) in enumerate(
                    _lines(stream, args.entity, args.min_score), start=1
                ):
                    del line
                    for finding in findings:
                        count += 1
                        _report(args, path, number, finding)
        except OSError as error:
            failed = True
            print(f"nirnama: {_shown(args, str(error))}", file=sys.stderr)
    if args.format == "text":
        print(f"{count} finding(s)", file=sys.stderr)
    return 2 if failed else int(count > 0)


def _report(args: argparse.Namespace, path: str, line: int | None, finding: Finding) -> None:
    """Print one finding. ``line`` is None for a finding in the file name."""
    path = _shown(args, path)
    value = finding.value if args.show_values else partial(finding)
    if args.format == "json":
        record = {
            "path": path,
            "line": line,
            "column": None if line is None else finding.start + 1,
            "entity": finding.entity.value,
            "score": finding.score,
            "value": value,
            "reason": finding.reason,
        }
        print(json.dumps(record))
    else:
        place = f"{path}:{line}:{finding.start + 1}:" if line else f"{path}: file name:"
        print(f"{place} {finding.entity} {value} (score {finding.score:.2f}; {finding.reason})")


def _files(paths: list[str]) -> Iterator[tuple[str, str]]:
    """Yield every file with the argument it was found through."""
    for path in paths:
        if path == "-" or not os.path.isdir(path):
            yield path, path
            continue
        for root, folders, names in os.walk(path):
            folders[:] = sorted(
                f for f in folders if not f.startswith(".") and f not in SKIPPED_DIRS
            )
            for name in sorted(names):
                full = Path(root, name)
                if full.is_file():
                    yield str(full), path


def _is_binary(path: str) -> bool:
    with open(path, "rb") as file:
        return b"\0" in file.read(8192)
