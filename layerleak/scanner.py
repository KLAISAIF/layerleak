"""Tie it together: walk every layer, scan each file for secrets, and flag files
that were deleted in a later layer but are still recoverable from an earlier one."""
from __future__ import annotations

from dataclasses import dataclass, field

from . import secrets
from .image import Image, load_image

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Result:
    path: str
    layer_index: int
    layer_digest: str
    deleted: bool                 # whited-out in a later layer (secret "not gone")
    deleted_in_layer: int | None
    findings: list                # list[secrets.Finding]

    @property
    def severity(self):
        if not self.findings:
            return "low"
        s = min(self.findings, key=lambda f: _SEV_ORDER.get(f.severity, 9))
        # a recoverable-deleted secret is always at least high
        return "high" if self.deleted and _SEV_ORDER[s.severity] > 1 else s.severity


@dataclass
class Scan:
    image: Image
    results: list = field(default_factory=list)

    @property
    def deleted_secret_count(self):
        return sum(1 for r in self.results if r.deleted)


def scan_image(tar_path: str) -> Scan:
    img = load_image(tar_path)
    deleted = img.deleted_paths()
    scan = Scan(image=img)

    for fe in img.files:
        findings = secrets.scan(fe.path, fe.data)
        if not findings:
            continue
        w = deleted.get(fe.path)
        is_deleted = w is not None and fe.layer_index < w.layer_index
        scan.results.append(
            Result(
                path=fe.path,
                layer_index=fe.layer_index,
                layer_digest=fe.layer_digest,
                deleted=is_deleted,
                deleted_in_layer=(w.layer_index if is_deleted else None),
                findings=findings,
            )
        )

    scan.results.sort(key=lambda r: (not r.deleted, _SEV_ORDER.get(r.severity, 9), r.path))
    return scan
