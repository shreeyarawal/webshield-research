"""Summarize a completed, manually labeled evaluation table.

Usage: python WebShield_Results_Checker.py results.csv

Required CSV columns:
case_id,label,webshield_flagged,webshield_blocked,crs_flagged,crs_blocked

Use legitimate or malicious for label and yes, no, or unobserved for
each outcome. A blank outcome also means unobserved. One case_id per
row, with paired outcomes from the same input. Only include held-out
cases in the table. Use your saved logs to verify the outcomes.
"""

import argparse
import csv
from collections import Counter
from pathlib import Path


OUTCOMES = (
    "webshield_flagged", "webshield_blocked", "crs_flagged", "crs_blocked"
)
REQUIRED = {"case_id", "label", *OUTCOMES}
LABELS = ("legitimate", "malicious")


def load_results(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        missing = REQUIRED.difference(reader.fieldnames or ())
        if missing:
            raise ValueError("Missing columns: " + ", ".join(sorted(missing)))

        results = []
        seen = set()
        for line, row in enumerate(reader, 2):
            case_id = (row["case_id"] or "").strip()
            if not case_id or case_id in seen:
                raise ValueError(f"Row {line}: case ID is empty or repeated")
            seen.add(case_id)
            label = (row["label"] or "").strip().lower()
            if label not in LABELS:
                raise ValueError(f"Row {line}: use legitimate or malicious")
            result = {"case_id": case_id, "label": label}
            for field in OUTCOMES:
                value = (row[field] or "").strip().lower() or "unobserved"
                if value not in {"yes", "no", "unobserved"}:
                    raise ValueError(f"Row {line}: invalid value for {field}")
                result[field] = value
            results.append(result)

    if not results:
        raise ValueError("The CSV has no evaluated cases")
    return results


def percentage(numerator, denominator):
    return f"{numerator / denominator:.2%} ({numerator}/{denominator})" if denominator else "undefined"


def summarize(results):
    labels = Counter(row["label"] for row in results)
    print(f"Cases: {len(results)} ({labels['legitimate']} legitimate, {labels['malicious']} malicious)")
    for field in OUTCOMES:
        counts = Counter((row["label"], row[field]) for row in results)
        tp = counts["malicious", "yes"]
        fn = counts["malicious", "no"]
        fp = counts["legitimate", "yes"]
        tn = counts["legitimate", "no"]
        print(f"\n{field}: TP={tp}, FN={fn}, FP={fp}, TN={tn}")
        print(f"  Unobserved: legitimate={counts['legitimate', 'unobserved']}, "
              f"malicious={counts['malicious', 'unobserved']}")
        print(f"  Recall: {percentage(tp, tp + fn)}")
        print(f"  False-positive rate: {percentage(fp, fp + tn)}")
        print(f"  Precision: {percentage(tp, tp + fp)}")
        print(f"  Accuracy: {percentage(tp + tn, tp + fn + fp + tn)}")

    for action in ("flagged", "blocked"):
        ws = f"webshield_{action}"
        crs = f"crs_{action}"
        print(f"\nPaired {action} decisions")
        for label in LABELS:
            counts = Counter((row[ws], row[crs]) for row in results if row["label"] == label)
            observed = sum(counts[pair] for pair in (("yes", "yes"), ("yes", "no"), ("no", "yes"), ("no", "no")))
            print(f"  {label}: both={counts['yes', 'yes']}, WebShield only={counts['yes', 'no']}, "
                  f"CRS only={counts['no', 'yes']}, neither={counts['no', 'no']}, "
                  f"incomplete={labels[label] - observed}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    args = parser.parse_args()
    try:
        summarize(load_results(args.results))
    except (OSError, ValueError) as error:
        parser.exit(2, f"Error: {error}\n")


if __name__ == "__main__":
    main()
