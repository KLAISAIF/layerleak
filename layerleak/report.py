"""Render a :class:`~layerleak.scanner.Scan` as a human report or SARIF 2.1.0."""
from __future__ import annotations

import json

from .scanner import Scan

_ICON = {"critical": "!!", "high": "!", "medium": "-", "low": "."}
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def text_report(scan: Scan, color: bool = True) -> str:
    img = scan.image
    lines = []
    lines.append(f"LayerLeak — {img.source}")
    lines.append(f"  layers: {len(img.layer_digests)}   files scanned: {len(img.files)}")
    lines.append("")

    if not scan.results:
        lines.append("  No secrets found. ✓")
        return "\n".join(lines)

    ndel = scan.deleted_secret_count
    if ndel:
        lines.append(f"  ⚠  {ndel} secret(s) were DELETED in a later layer but are still "
                     f"recoverable from an earlier one.")
        lines.append("")

    for r in scan.results:
        tag = "DELETED-BUT-RECOVERABLE" if r.deleted else "present"
        where = f"layer {r.layer_index} ({r.layer_digest[:19]})"
        if r.deleted:
            where += f"  →  whiteout added in layer {r.deleted_in_layer}"
        lines.append(f"[{r.severity.upper()}] {r.path}   ({tag})")
        lines.append(f"    {where}")
        for f in r.findings:
            extra = f"  decodes→ {f.decoded}" if f.decoded else ""
            lines.append(f"      {_ICON.get(f.severity,'?')} {f.rule}: {f.snippet}{extra}")
        lines.append("")

    lines.append(f"Summary: {len(scan.results)} file(s) with findings, "
                 f"{ndel} recoverable-deleted.")
    return "\n".join(lines)


def sarif_report(scan: Scan) -> str:
    rules = {}
    results = []
    for r in scan.results:
        for f in r.findings:
            rules.setdefault(f.rule, {"id": f.rule,
                                      "shortDescription": {"text": f.rule.replace("-", " ")}})
            msg = f"{f.rule} in {r.path}"
            if r.deleted:
                msg += f" (deleted in layer {r.deleted_in_layer} but recoverable)"
            if f.decoded:
                msg += f" [base64 decodes to: {f.decoded}]"
            results.append({
                "ruleId": f.rule,
                "level": _SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": msg},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": r.path},
                        "region": {"startLine": 1},
                    }
                }],
                "properties": {"layer": r.layer_index, "deleted": r.deleted},
            })
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "LayerLeak", "informationUri":
                                "https://github.com/KLAISAIF/layerleak",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)
