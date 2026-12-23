"""Compare frozen report exports against independently reviewed citation labels."""

import argparse
import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, allow_nan=False).encode()).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def evaluate(manifest, run):
    check(
        run["dataset"] == manifest["dataset"] and run["revision"] == manifest["revision"],
        "dataset mismatch",
    )
    check(
        run["version"] and run["producer"] != manifest["reviewer"] and manifest["reviewer"],
        "independent reviewer required",
    )
    cost = run["cost_usd"]
    check(type(cost) in (int, float) and math.isfinite(cost) and cost >= 0, "invalid cost")
    cases = {c["id"]: c for c in manifest["cases"]}
    check(cases and len(cases) == len(manifest["cases"]), "empty or duplicate case")
    records = defaultdict(list)
    for row in run["records"]:
        check(row["id"] in cases, "unregistered record")
        records[row["id"]].append(row)
    groups = defaultdict(Counter)
    reviews = []
    for key, c in cases.items():
        check(c["split"] in ("golden", "historical", "blind", "uncertain"), "invalid split")
        group = c["environment"] + "/" + c["split"]
        counts = groups[group]
        rows = records[key]
        label = c["label"]
        check(
            label in ("supported", "contradicted", "insufficient", "unknown", "na"),
            "invalid review",
        )
        reason = None
        if label == "na":
            counts["na"] += 1
            if rows:
                reason = "unexpected"
        elif label == "unknown":
            reason = "unverified"
        else:
            counts["eligible"] += 1
            if not rows:
                reason = "missing"
            elif len(rows) > 1:
                reason = "duplicate"
            else:
                row = rows[0]
                p = row["confidence"]
                check(type(p) in (float, int) and 0 <= p <= 1, "invalid confidence")
                check(
                    row["decision"] in ("supported", "contradicted", "insufficient"),
                    "invalid decision",
                )
                if row["decision"] != label:
                    reason = "disagreement"
                elif not c["source"] or row["source"] != c["source"]:
                    reason = "citation"
                else:
                    counts["correct"] += 1
                counts["squared_error"] += (p - int(reason is None)) ** 2
                counts["judged"] += 1
        if reason:
            counts[reason] += 1
            reviews.append({"id": key, "reason": reason})
    for g in groups.values():
        g["accuracy"] = g["correct"] / g["eligible"] if g["eligible"] else None
        g["brier"] = g["squared_error"] / g["judged"] if g["judged"] else None
    return {
        "version": run["version"],
        "cost_usd": cost,
        "hash": digest(run),
        "groups": dict(groups),
        "review": reviews,
    }


def compare(manifest, base, candidate):
    a, b = [evaluate(manifest, x) for x in (base, candidate)]
    check(a["version"] != b["version"], "distinct versions required")
    reasons = []
    for name, old in a["groups"].items():
        new = b["groups"][name]
        if new["accuracy"] is None or not new["judged"]:
            reasons.append(name + " incomplete")
        elif old["accuracy"] > new["accuracy"]:
            reasons.append(name + " accuracy regression")
        if (
            old["brier"] is not None
            and new["brier"] is not None
            and new["brier"] > old["brier"] + 1e-9
        ):
            reasons.append(name + " confidence regression")
    if b["review"]:
        reasons.append("pending review")
    if b["cost_usd"] > a["cost_usd"]:
        reasons.append("cost increased")
    return {"manifest": digest(manifest), "baseline": a, "candidate": b, "holds": reasons}


def dashboard(report):
    a, b = report["baseline"], report["candidate"]
    lines = [
        "# Report QA",
        "",
        "Group | Eligible | Before | After | Brier before | Brier after",
        "---|---:|---:|---:|---:|---:",
    ]
    for name, x in a["groups"].items():
        y = b["groups"][name]
        lines.append(
            " | ".join(
                map(
                    str, [name, x["eligible"], x["accuracy"], y["accuracy"], x["brier"], y["brier"]]
                )
            )
        )
    lines += [
        "",
        f"USD {a['cost_usd']} -> {b['cost_usd']}",
        "",
        *["- " + s for s in report["holds"] or ["Ready for human review"]],
    ]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    for key in ("manifest", "base", "candidate", "output"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    report = compare(
        *(
            json.loads(p.read_text(encoding="utf-8-sig"))
            for p in (args.manifest, args.base, args.candidate)
        )
    )
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "audit.json").write_text(json.dumps(report, indent=2), encoding="utf8")
    (args.output / "dashboard.md").write_text(dashboard(report), encoding="utf8")
    print(dashboard(report))
    return int(bool(report["holds"]))


if __name__ == "__main__":
    raise SystemExit(main())
