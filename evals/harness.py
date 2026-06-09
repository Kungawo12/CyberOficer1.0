"""
Eval harness — the scoring ENGINE (no test data here, just the maths + report).

A "case" is a 3-tuple: (name, expected, predicted)
  - expected  : bool — SHOULD this be flagged as a problem?  (the ground truth)
  - predicted : bool — DID the detector flag it?              (what the code actually did)

From those we build the CONFUSION MATRIX and the two metrics that matter in security:
  precision = TP / (TP + FP)  → of what we flagged, how much was real (high = few false alarms)
  recall    = TP / (TP + FN)  → of real problems, how many we caught   (high = few misses)
F1 is their harmonic mean; accuracy is the plain hit-rate.
"""


def score(cases: list) -> dict:
    """Tally TP/FP/FN/TN over a list of (name, expected, predicted) and compute metrics."""
    tp = fp = fn = tn = 0
    rows = []
    for name, expected, predicted in cases:
        if expected and predicted:
            tag = "TP"; tp += 1          # correctly flagged a real problem
        elif (not expected) and predicted:
            tag = "FP"; fp += 1          # FALSE ALARM — flagged something clean
        elif expected and (not predicted):
            tag = "FN"; fn += 1          # MISS — failed to flag a real problem
        else:
            tag = "TN"; tn += 1          # correctly left a clean thing alone
        rows.append((name, expected, predicted, expected == predicted, tag))

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall    = tp / (tp + fn) if (tp + fn) else 1.0
    f1        = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    accuracy  = (tp + tn) / len(cases) if cases else 1.0
    passed    = sum(1 for r in rows if r[3])
    return {"rows": rows, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1, "accuracy": accuracy,
            "passed": passed, "total": len(cases)}


def format_report(suite_name: str, r: dict) -> str:
    """Human-readable per-suite report — one line per case, then the metrics."""
    lines = [f"\n── Suite: {suite_name}  ({r['total']} cases) ──"]
    for name, expected, predicted, ok, tag in r["rows"]:
        mark = "✓" if ok else "✗"
        exp  = "FLAG " if expected else "clean"
        got  = "FLAG " if predicted else "clean"
        note = {"FP": "  ← FALSE ALARM", "FN": "  ← MISS"}.get(tag, "")
        lines.append(f"  {mark} {name:46} expect={exp} got={got} [{tag}]{note}")
    lines.append(f"  → precision {r['precision']:.2f} · recall {r['recall']:.2f} · "
                 f"F1 {r['f1']:.2f} · accuracy {r['accuracy']:.2f}   "
                 f"({r['passed']}/{r['total']} passed)")
    return "\n".join(lines)
