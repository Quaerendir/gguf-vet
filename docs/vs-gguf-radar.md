# gguf-vet and gguf-radar

[gguf-radar](https://github.com/Root0ne/gguf-radar) is the reference scanner for the attacks in the Malspark
research. gguf-vet was written to sweep a machine and to give a second opinion from independent code. On the
synthetic files used in the tests (clean, vocabulary-only, appended executable, poisoned template) both give the same
verdict. They differ in scope.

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

## Directory mode (gguf-radar 0.1.2, commit 7f911b9)

`gguf-radar scan <directory>` only looks at files named `*.gguf` (and template files). Ollama stores models as
`blobs/sha256-<hex>` with no extension, so a directory of Ollama blobs has nothing to scan, and the verdict is still
`CLEAN` with exit code 0:

```bash
gguf-radar scan ~/.ollama/models/blobs
# [CLEAN] ...  Note: No .gguf or chat template files found in directory
```

Scanning each blob by explicit path works, and that is what gguf-vet does when it runs gguf-radar. Suggested
behaviour for gguf-radar: treat a directory with no scannable file as `ERROR` or a distinct "nothing scanned"
result, and/or recognise GGUF files by their magic bytes.

## Triage notes (not bugs)

These radar results were checked by hand and look like false positives, which the radar documentation anticipates:

- `syntax_anomaly` on templates that use the `{% generation %}` tag (a training-time extension used by
  Hugging Face tooling).
- `conditional_logic_bomb` on a Gemma template that inspects `tool_responses`.
- `Zero-scale blocks ... do not look like quantizer output` on large Q4_K and Q8_0 models. On one Q8_0 MoE model the
  bytes under the zero scales had entropy 6.89 bits per byte, dominated by -1, 0 and plus or minus 127, which is
  consistent with a quantizer artifact and not with encrypted data. This is evidence, not proof.
