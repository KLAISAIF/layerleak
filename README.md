# LayerLeak 🕳️

**Find secrets that were "deleted" from a Docker image — but never actually left it.**

Deleting a file in a Dockerfile (`RUN rm secret`, a later `COPY`, even a multi-stage
rebuild) does **not** remove it from the image. Each layer is a diff: a deletion only
writes an OverlayFS *whiteout* marker in a **later** layer, while the file's bytes stay
in the **earlier** layer. Anyone who pulls the image can still read them.

LayerLeak walks every layer of a `docker save` tarball, reconstructs these
deleted-but-recoverable files, and scans all layers for secrets (keys, tokens,
`.env` files, private keys) — reporting where each one was introduced and whether it
was later "deleted."

```text
$ layerleak image.tar

LayerLeak — image.tar
  layers: 4   files scanned: 5

  ⚠  2 secret(s) were DELETED in a later layer but are still recoverable from an earlier one.

[CRITICAL] app/deploy_key   (DELETED-BUT-RECOVERABLE)
    layer 0 (aea065f61baa4e528bb)  →  whiteout added in layer 1
      !! private-key-block: ----…---- (len 31)

[HIGH] app/flag.b64   (DELETED-BUT-RECOVERABLE)
    layer 2 (354435cc506cd8caf5a)  →  whiteout added in layer 3
      - base64-encoded-secret: TGF5…fQ== (len 56)  decodes→ Laye…ers}

[HIGH] app/config   (present)
    layer 0 (aea065f61baa4e528bb)
      ! stripe-secret-key: sk_l…CDEF (len 30)
```

## Why it matters

A very common mistake: a secret is copied in, used, then "cleaned up" in a later build
step — and the team ships the image believing it's gone. It isn't. `docker history`,
`dive`, or a one-line `tar -x` recover it. LayerLeak automates that check.

## What it detects

- **Deleted-but-recoverable files** — the headline: files hidden by a whiteout whose
  content still exists below (always ranked first, raised to at least *high*).
- **Secrets by content** — AWS keys, private keys, Stripe/Google/GitHub/Slack tokens,
  JWTs, and `KEY=`/`PASSWORD=`/`TOKEN=` env lines.
- **Base64-wrapped secrets** — long base64 runs are decoded and re-scanned, so a secret
  hidden behind one base64 layer is still caught (with the decoded value shown).
- **Sensitive filenames** — `.env`, `id_rsa`, `*.pem`, `.git-credentials`, etc.
- **High-entropy strings** — a low-severity last resort for raw keys (base-image noise
  like public keys and binaries is skipped).

## Install & use

No dependencies — pure Python standard library (3.9+).

```bash
git clone https://github.com/KLAISAIF/layerleak && cd layerleak
pip install -e .          # optional; or just run the module

# produce an image tarball and scan it
docker save my/image:tag -o image.tar
layerleak image.tar                    # or:  python -m layerleak image.tar
layerleak image.tar -f sarif -o out.sarif
```

### Options

| flag | meaning |
|------|---------|
| `-f, --format {text,sarif}` | human report (default) or SARIF 2.1.0 for CI code-scanning |
| `-o, --output FILE` | write to a file instead of stdout |
| `--fail-on {any,deleted,never}` | exit non-zero on any finding / only recoverable-deleted (default) / never |

### In CI (GitHub Actions)

```yaml
- run: docker save my/image:tag -o image.tar
- run: python -m layerleak image.tar -f sarif -o layerleak.sarif
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: layerleak.sarif }
```

The `--fail-on deleted` default makes the job fail only when a secret was deleted yet is
still recoverable — the highest-signal case — so it's safe to gate merges on.

## Try it with no Docker

```bash
python -m tests.fixtures demo-image.tar   # builds a deliberately-vulnerable image
layerleak demo-image.tar
```

## Development

```bash
python tests/test_layerleak.py   # or: python -m pytest
```

## How it works

1. Read `manifest.json` for the ordered layer list (legacy Docker and OCI both supported).
2. Open each layer tar (gzip-decompress OCI blobs as needed) and record every regular
   file plus every whiteout (`.wh.<name>`, `.wh..wh..opq`).
3. A file present in layer *i* and whited-out in layer *j > i* is
   **deleted-but-recoverable**.
4. Run the secret rules (+ base64 decode pass) over every file; rank recoverable-deleted
   findings first.

## Roadmap

- Pull images directly from a registry (no `docker save` step).
- Map each secret to the exact Dockerfile instruction (via the image config history).
- Baseline/allowlist file to suppress known-safe findings.
- Ship as a reusable GitHub Action.

## License

MIT — see [LICENSE](LICENSE).

> Built for the UPB *Software Security and Privacy* course, Assignment 2 (open-source
> software security project). AI assistance (Claude / Opus) was used in development.
