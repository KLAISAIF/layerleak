"""Parse a Docker/OCI image tarball into ordered layers and extract file entries,
tracking whiteouts (files 'deleted' in a later layer that still live in an earlier one).

A `docker save` tarball comes in two shapes, both handled here:

* legacy Docker: ``manifest.json`` lists ``Layers: ["<hash>/layer.tar", ...]``; each
  layer is a plain tar.
* OCI (BuildKit / newer Docker): ``manifest.json`` lists ``Layers:
  ["blobs/sha256/<hash>", ...]``; each layer blob is usually gzip-compressed.

Whiteouts (OverlayFS convention, as used by Docker image layers):

* ``<dir>/.wh.<name>``      -> file/dir ``<dir>/<name>`` is removed from this layer down.
* ``<dir>/.wh..wh..opq``    -> opaque dir: everything previously in ``<dir>`` is hidden.
"""
from __future__ import annotations

import gzip
import io
import json
import tarfile
from dataclasses import dataclass, field

WHITEOUT_PREFIX = ".wh."
OPAQUE_MARKER = ".wh..wh..opq"
# Don't pull whole giant files into memory; flag them but cap what we read.
MAX_FILE_BYTES = 5 * 1024 * 1024


@dataclass
class FileEntry:
    """One regular-file path as seen inside one layer."""

    path: str            # normalised path, no leading "./" or "/"
    layer_index: int     # 0-based position in the layer stack
    layer_digest: str    # sha256:... (or the layer's archive name)
    size: int
    data: bytes          # up to MAX_FILE_BYTES of content
    truncated: bool = False


@dataclass
class Whiteout:
    path: str            # the path that was deleted (the target, not the .wh. marker)
    layer_index: int
    layer_digest: str
    opaque: bool = False


@dataclass
class Image:
    source: str
    layer_digests: list = field(default_factory=list)
    files: list = field(default_factory=list)       # list[FileEntry], every layer
    whiteouts: list = field(default_factory=list)    # list[Whiteout]

    # --- derived views -------------------------------------------------------
    def deleted_paths(self):
        """Paths removed by an explicit whiteout in some layer."""
        return {w.path: w for w in self.whiteouts if not w.opaque}

    def recoverable_deleted_files(self):
        """Files that were whited-out in a later layer but whose content still
        exists in an earlier layer -> a 'deleted' secret that did not go away."""
        dels = self.deleted_paths()
        out = []
        for fe in self.files:
            w = dels.get(fe.path)
            if w is not None and fe.layer_index < w.layer_index:
                out.append((fe, w))
        return out


def _open_layer_tar(raw):
    """Open a layer blob as a tar, whether gzip-compressed (OCI) or plain."""
    if raw[:2] == b"\x1f\x8b":  # gzip magic
        raw = gzip.decompress(raw)
    return tarfile.open(fileobj=io.BytesIO(raw), mode="r:")


def _norm(path: str) -> str:
    path = path.lstrip("./")
    while path.startswith("/"):
        path = path[1:]
    return path


def load_image(tar_path: str) -> Image:
    """Load an image tarball and return an :class:`Image` with per-layer files
    and whiteouts, layers in application (bottom-to-top) order."""
    with tarfile.open(tar_path, mode="r:*") as outer:
        names = set(outer.getnames())

        if "manifest.json" not in names:
            raise ValueError(
                "not a docker/oci image tar (no manifest.json). "
                "Produce one with:  docker save <image> -o image.tar"
            )
        manifest = json.loads(outer.extractfile("manifest.json").read())
        layer_names = manifest[0]["Layers"]

        img = Image(source=tar_path, layer_digests=list(layer_names))

        for idx, lname in enumerate(layer_names):
            member = outer.getmember(lname)
            raw = outer.extractfile(member).read()
            digest = lname.split("/")[-1]
            try:
                layer = _open_layer_tar(raw)
            except (tarfile.TarError, OSError):
                continue
            with layer:
                for ti in layer.getmembers():
                    name = ti.name
                    base = name.rsplit("/", 1)[-1]
                    parent = name[: len(name) - len(base)]

                    if base == OPAQUE_MARKER:
                        img.whiteouts.append(
                            Whiteout(_norm(parent.rstrip("/")), idx, digest, opaque=True)
                        )
                        continue
                    if base.startswith(WHITEOUT_PREFIX):
                        target = parent + base[len(WHITEOUT_PREFIX):]
                        img.whiteouts.append(Whiteout(_norm(target), idx, digest))
                        continue
                    if not ti.isfile():
                        continue

                    f = layer.extractfile(ti)
                    if f is None:
                        continue
                    data = f.read(MAX_FILE_BYTES + 1)
                    truncated = len(data) > MAX_FILE_BYTES
                    if truncated:
                        data = data[:MAX_FILE_BYTES]
                    img.files.append(
                        FileEntry(_norm(name), idx, digest, ti.size, data, truncated)
                    )
    return img
