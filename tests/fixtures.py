"""Build a tiny, self-contained Docker/OCI image tarball in memory — used by the
tests and by ``make-demo-image`` so the project needs no Docker to run or demo."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
import time


def _tar_bytes(entries: dict) -> bytes:
    """entries: {path: bytes}. Returns a plain (uncompressed) tar as bytes."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:") as t:
        for path, data in entries.items():
            ti = tarfile.TarInfo(path)
            ti.size = len(data)
            ti.mtime = 0
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def build_demo_image(path: str) -> str:
    """Write a deliberately-vulnerable demo image to ``path``:

    * layer 0 adds ``app/config`` with an env secret, and ``app/deploy_key`` (a
      'private key') — then the image 'removes' deploy_key in a later layer.
    * layer 1 adds ``app/main.py`` and a whiteout that deletes ``app/deploy_key``.
    * layer 2 adds ``app/flag.b64`` (a base64-wrapped secret) and deletes it too.
    """
    secret_key = (
        b"-----BEGIN RSA PRIVATE KEY-----\n"
        b"MIIBOgIBAAJBAKj34GkxFhD9fakefakefakefakefakefakefake\n"
        b"-----END RSA PRIVATE KEY-----\n"
    )
    flag_plain = b"LayerLeak{secrets_persist_in_old_layers}"
    layer0 = _tar_bytes({
        "app/config": b"DB_HOST=db.internal\nAPI_KEY=sk_live_0123456789abcdefABCDEF\n",
        "app/deploy_key": secret_key,
        "app/main.py": b"print('hello')\n",
    })
    layer1 = _tar_bytes({
        "app/.wh.deploy_key": b"",          # 'delete' the private key
        "app/README.md": b"clean image, nothing to see here\n",
    })
    layer2 = _tar_bytes({
        "app/flag.b64": base64.b64encode(flag_plain) + b"\n",
    })
    layer3 = _tar_bytes({
        "app/.wh.flag.b64": b"",            # 'delete' the base64 secret
    })

    blobs = {}
    digests = []
    for lb in (layer0, layer1, layer2, layer3):
        d = hashlib.sha256(lb).hexdigest()
        blobs[f"blobs/sha256/{d}"] = lb
        digests.append(f"blobs/sha256/{d}")

    config = json.dumps({"architecture": "amd64", "os": "linux"}).encode()
    cdig = hashlib.sha256(config).hexdigest()
    manifest = json.dumps([{
        "Config": f"blobs/sha256/{cdig}",
        "RepoTags": ["layerleak-demo:latest"],
        "Layers": digests,
    }]).encode()

    with tarfile.open(path, "w:") as out:
        def add(name, data):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mtime = int(time.time())
            out.addfile(ti, io.BytesIO(data))
        for name, data in blobs.items():
            add(name, data)
        add(f"blobs/sha256/{cdig}", config)
        add("manifest.json", manifest)
    return path


if __name__ == "__main__":
    import sys
    dest = sys.argv[1] if len(sys.argv) > 1 else "demo-image.tar"
    build_demo_image(dest)
    print(f"wrote {dest}")
