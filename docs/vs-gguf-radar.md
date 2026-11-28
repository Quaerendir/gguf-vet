# gguf-vet and gguf-radar

[gguf-radar](https://github.com/Root0ne/gguf-radar) is the reference scanner for the attacks in the Malspark
research. gguf-vet was written to sweep a machine and to give a second opinion from independent code. On the
synthetic files used here (clean, vocabulary-only, appended executable, poisoned template) both give the same verdict,
except for the two cases below. They differ in scope.

| | gguf-radar | gguf-vet |
| --- | --- | --- |
| Zero-scale-block steganography (Q8_0, Q4_K) | yes | no (use gguf-radar) |
| Jinja AST analysis of the template | yes | no, pattern checks only, plus obfuscation and encoding checks |
| `sanitize` (rebuild without the tail) | yes | no |
| Remote Hugging Face scans without downloading weights | yes | no |
| Finds model files by content (Ollama blobs have no extension) | no, directory mode looks at `.gguf` files | yes |
| Ollama manifests and layers, blob digests | no | yes |
| Hugging Face cache (symlinks), `auto_map`, scripts and executables in repos | partial (templates) | yes |
| Coverage report (examined, skipped, errors) | no | yes |
| Baseline for "changed since I vetted it" | no | yes |
| Dependencies | `numpy`, `jinja2` | none |

## Differences found while comparing (gguf-radar 0.1.1, commit 33a45b3)

Both are reproducible with synthetic files from `test_gguf_vet.py`. Neither was exploitable with mainline
llama.cpp types at the time of writing; they are fail-open behaviours.

### 1. An unknown tensor type switches off the tail check and the result is CLEAN

`parse_gguf_stream` sets `expected_eof = 0` as soon as a tensor has a ggml type missing from `GGML_BLOCK_INFO`
(`parser.py`, around lines 505-509). The overlay check requires `expected_eof > 0` (around line 557, and in
`hf_scanner.py` around line 385). The scan path never reports `unknown_quant_types` (only `cdr.py` uses it, to
refuse `sanitize`), so an executable appended to such a file gives:

```bash
python3 -c "import test_gguf_vet as t; t.make_gguf('u.gguf', ttype=99, tail=t.PE)"
gguf-radar scan u.gguf        # [CLEAN], exit code 0
```

The same payload after a tensor of a known type gives `MALICIOUS` and exit code 2. The type table matches
llama.cpp today (types 0-43), so this matters when llama.cpp adds a type before the table does. A fix that keeps
the strict check: when the last tensor by offset has a known type the end of the data is computable even if an
earlier tensor is unknown; otherwise report `SUSPICIOUS` ("end of weights not computable") or scan the tail.

### 2. Directory mode reports CLEAN for a directory it did not scan

```bash
gguf-radar scan ~/.ollama/models/blobs
# [CLEAN] ...  Note: No .gguf or chat template files found in directory     (exit code 0)
```

Ollama stores models as `blobs/sha256-<hex>` with no extension, so nothing is scanned and the verdict is still
`CLEAN`. Scanning each blob by explicit path works. Suggested behaviour: treat a directory with no scannable file as
`ERROR` or a distinct "nothing scanned" result, and/or detect GGUF by its magic bytes.

## Triage notes (not bugs)

These radar results were checked by hand and look like false positives, which the radar documentation anticipates:

- `syntax_anomaly` on templates that use the `{% generation %}` tag (a training-time extension used by
  Hugging Face tooling).
- `conditional_logic_bomb` on a Gemma template that inspects `tool_responses`.
- `Zero-scale blocks ... do not look like quantizer output` on large Q4_K and Q8_0 models. On one Q8_0 MoE model the
  bytes under the zero scales had entropy 6.89 bits per byte, dominated by -1, 0 and plus or minus 127, which is
  consistent with a quantizer artifact and not with encrypted data. This is evidence, not proof.
