"""Check that every TESTED cell in docs/STATUS.md is backed by a clean run.

A TESTED (LINUX) / TESTED (WINDOWS) cell is honest only when the
results file it links to exists and the run recorded 0 failed / 0
errors for the tests of that component. The component's tests come
from the row's own ``Tests: `test_x.py` `` list (in the Linux cell);
a failure counts when the failed test's file is one of those files.
When a results file records failures but lists no per-test failures,
any failure counts for every row citing it (conservative: the checker
cannot prove the row's tests passed).

Usage (from the repo root)::

    python -m evals.check_status
    python -m evals.check_status --status docs/STATUS.md

Exit 0 when every TESTED cell checks out, 1 (naming the row, the
results file and the failing test(s)) otherwise. Standard library
only, so it runs in CI with nothing extra installed.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STATUS = REPO_ROOT / "docs" / "STATUS.md"

_TESTED_RE = re.compile(r"\*\*TESTED \((LINUX|WINDOWS)\)\*\*")
_RESULTS_LINK_RE = re.compile(r"\[results\]\(([^)]+)\)")
_TEST_FILE_RE = re.compile(r"(test_[A-Za-z0-9_]+\.py)")
_NODE_RE = re.compile(r"(tests/test_[A-Za-z0-9_]+\.py::[^\s`]+)")
_COUNT_RE = re.compile(r"^-\s*(Failed|Errors):\s*(\d+)\s*$", re.MULTILINE)


def parse_status_rows(text: str) -> list[dict]:
    """Parse the component table of STATUS.md into row dicts.

    Each row has ``component``, ``linux_cell`` and ``windows_cell``
    (raw cell text). Header, separator and non-table lines are skipped.
    """
    rows: list[dict] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 6:
            continue
        if all(set(c) <= set("-: ") for c in cells):
            continue  # |---|---| separator
        component = cells[0].strip("*").strip()
        if component.lower() == "component":
            continue  # header row
        rows.append({
            "component": component,
            "linux_cell": cells[2],
            "windows_cell": cells[3],
        })
    return rows


def row_test_files(row: dict) -> list[str] | None:
    """The row's test files, from its ``Tests: `test_x.py` `` list.

    The list lives in the Linux cell. Returns ``None`` when the row
    has no ``Tests:`` list — the caller then treats any failure in
    the cited run as relevant (conservative).
    """
    cell = row["linux_cell"]
    idx = cell.find("Tests:")
    if idx == -1:
        return None
    after = cell[idx + len("Tests:"):]
    tested = _TESTED_RE.search(after)
    if tested:
        after = after[:tested.start()]
    files = _TEST_FILE_RE.findall(after)
    # De-duplicate, preserving order.
    return list(dict.fromkeys(files))


def parse_results_file(text: str) -> dict:
    """Parse a results file (evals/record_run.py format).

    Returns ``{"failed": int, "errors": int, "failed_nodes": [str]}``
    where ``failed_nodes`` are the ``tests/test_x.py::test_y`` node ids
    from the ``## Failed tests`` section (FAILED and ERROR lines).
    Raises ``ValueError`` when the counts cannot be parsed.
    """
    counts = dict(_COUNT_RE.findall(text))
    if "Failed" not in counts or "Errors" not in counts:
        raise ValueError("could not parse Failed/Errors counts")
    failed_nodes: list[str] = []
    in_section = False
    for line in text.splitlines():
        if line.startswith("## "):
            in_section = line.strip() == "## Failed tests"
            continue
        if in_section and ("FAILED" in line or "ERROR" in line):
            match = _NODE_RE.search(line)
            if match:
                failed_nodes.append(match.group(1))
    return {
        "failed": int(counts["Failed"]),
        "errors": int(counts["Errors"]),
        "failed_nodes": failed_nodes,
    }


def _node_file(node: str) -> str:
    return node.split("::", 1)[0].split("/", 1)[1]


def check_status_file(status_path: Path) -> list[str]:
    """Check the STATUS.md at ``status_path``; return problem strings.

    Empty list means every TESTED cell is backed by a clean run for
    that component's tests. Each problem names the row, the platform,
    the results file and (when known) the failing test(s).
    """
    status_path = Path(status_path)
    docs_dir = status_path.parent
    try:
        text = status_path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"STATUS.md not readable: {status_path} ({exc})"]
    problems: list[str] = []
    for row in parse_status_rows(text):
        test_files = row_test_files(row)
        for platform, cell in (("LINUX", row["linux_cell"]),
                               ("WINDOWS", row["windows_cell"])):
            if not _TESTED_RE.search(cell):
                continue
            if f"TESTED ({platform})" not in cell:
                continue
            link = _RESULTS_LINK_RE.search(cell)
            if link is None:
                problems.append(
                    f"{row['component']} TESTED ({platform}): no "
                    f"[results](...) link — no evidence for the claim")
                continue
            rel = link.group(1)
            results_path = docs_dir / rel
            if not results_path.is_file():
                problems.append(
                    f"{row['component']} TESTED ({platform}): results file "
                    f"does not exist: {rel} (resolved to {results_path})")
                continue
            try:
                parsed = parse_results_file(
                    results_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                problems.append(
                    f"{row['component']} TESTED ({platform}): cannot verify "
                    f"results file {rel}: {exc}")
                continue
            failed, errors = parsed["failed"], parsed["errors"]
            if failed == 0 and errors == 0 and not parsed["failed_nodes"]:
                continue
            if parsed["failed_nodes"]:
                relevant = [n for n in parsed["failed_nodes"]
                            if test_files is None
                            or _node_file(n) in test_files]
                if relevant:
                    names = ", ".join(relevant)
                    problems.append(
                        f"{row['component']} TESTED ({platform}): {rel} "
                        f"records failing test(s) of this component: {names}")
                # Failures only in other components' files do not
                # dishonour this row.
                continue
            # Counts say the run failed but no per-test list is given:
            # cannot prove this row's tests passed.
            problems.append(
                f"{row['component']} TESTED ({platform}): {rel} records "
                f"{failed} failed / {errors} errors but lists no failing "
                f"tests, so this row cannot be verified clean")
    return problems


def count_tested_cells(status_path: Path) -> int:
    """How many TESTED (LINUX/WINDOWS) cells the file contains."""
    text = Path(status_path).read_text(encoding="utf-8")
    return sum(
        1
        for row in parse_status_rows(text)
        for cell in (row["linux_cell"], row["windows_cell"])
        if _TESTED_RE.search(cell)
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: ``python -m evals.check_status``."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--status", type=Path, default=DEFAULT_STATUS,
                        help="STATUS.md to check "
                             "(default: docs/STATUS.md)")
    args = parser.parse_args(argv)
    problems = check_status_file(args.status)
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        print(f"check_status: {len(problems)} dishonest TESTED cell(s) in "
              f"{args.status}", file=sys.stderr)
        return 1
    checked = count_tested_cells(args.status)
    print(f"check_status: OK — {checked} TESTED cell(s) in {args.status} "
          f"are backed by clean runs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
