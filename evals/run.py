"""
Eval runner — run every suite, print the report, exit non-zero if anything regressed.

    python evals/run.py        # from the project root

The exit code is the point: 0 = all green, 1 = a regression. That lets this gate CI or a
pre-push hook later (same pattern as precheck.py) — so a change that breaks detection or
re-introduces a false positive can't be shipped silently.
"""
import os
import sys

# Make the project root importable no matter where this is run from.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools.paths import force_utf8_output         # noqa: E402
from evals.harness import score, format_report    # noqa: E402
from evals import suites                           # noqa: E402

force_utf8_output()   # Windows console is cp1252 — make ✅ → ─ printable, not fatal.


def main() -> int:
    print("\n" + "=" * 64)
    print("CYBEROFFICER — EVAL HARNESS   (detector accuracy on known cases)")
    print("=" * 64)

    all_green = True
    agg = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "passed": 0, "total": 0}
    for suite_fn in suites.ALL_SUITES:
        name, cases = suite_fn()
        r = score(cases)
        print(format_report(name, r))
        for k in agg:
            agg[k] += r[k]
        if r["passed"] != r["total"]:
            all_green = False

    # Overall precision/recall across all suites.
    p = agg["tp"] / (agg["tp"] + agg["fp"]) if (agg["tp"] + agg["fp"]) else 1.0
    rc = agg["tp"] / (agg["tp"] + agg["fn"]) if (agg["tp"] + agg["fn"]) else 1.0
    print("\n" + "=" * 64)
    print(f"OVERALL: {agg['passed']}/{agg['total']} cases passed · "
          f"precision {p:.2f} · recall {rc:.2f} · "
          f"FP={agg['fp']} (false alarms) · FN={agg['fn']} (misses)")
    print("RESULT:", "✅ ALL GREEN — safe to ship" if all_green
          else "❌ REGRESSION — fix before shipping")
    print("=" * 64 + "\n")
    return 0 if all_green else 1


if __name__ == "__main__":
    sys.exit(main())
