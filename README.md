# gguf-vet

Vet local model files before you load them. One Python file, standard library only, read-only.

`gguf-vet` looks for the tricks described in the Malspark research on malicious Hugging Face GGUF models
([write-up](https://malspark.com/blog/malicious-gguf-models-hugging-face/)):

- an executable appended after the weights, which every loader ignores, and
- a chat template edited so the model prints a command for the user or a coding agent to run.

It never loads, renders or executes a model file or a template. It parses bytes and runs pattern checks on text.

It is meant to sit next to [gguf-radar](https://github.com/Root0ne/gguf-radar), not replace it. gguf-radar has
deeper checks (zero-scale-block analysis, Jinja AST analysis, a `sanitize` mode). gguf-vet adds the things you need
to sweep a whole machine: detection by content, Ollama and Hugging Face cache support, a coverage report, a
baseline, and a second opinion that does not share code with gguf-radar. See [docs/vs-gguf-radar.md](docs/vs-gguf-radar.md).

## Quick start

```bash
python3 gguf_vet.py ~/models                       # files or directories, recursive
python3 gguf_vet.py ~/.ollama ~/.cache/huggingface/hub
python3 gguf_vet.py --radar /path/to/gguf-radar ~/models      # add gguf-radar as a second opinion
python3 gguf_vet.py --hash --json report.json ~/models        # also sha256 every GGUF, write a JSON report
```

Run it on another machine without installing anything:

```bash
ssh host 'python3 -I - --no-radar /srv/models' < gguf_vet.py      # Linux
ssh winhost 'python -I - --no-radar D:/models' < gguf_vet.py      # Windows (use forward slashes)
```

Tested on Python 3.14 (unit tests, Linux) and Python 3.12 (run on real model directories, Windows). No CI is set up
yet, so other Python versions are untested.

## What you get

```
gguf-vet 2.0.0  radar: gguf-radar 0.1.1
COVERAGE  examined: 6 GGUF, 0 safetensors, 0 template/config files, 9 Ollama manifests (10 layers), ...
          walked 35 files, 29 not model-related, skipped 0, scanner errors 0, radar runs 6
RESULT    CRITICAL 0 | REVIEW 1 | acknowledged 0 | OK/info only 15

== REVIEW ==
* registry.ollama.ai/example/model:Q4_K_M  (/path/to/blobs/sha256-2b41...)
    [REVIEW] RADAR_SUSPICIOUS:template_syntax: ...
```

The COVERAGE block is the point: it says how many files were really examined and how many were skipped and why
(permission denied, unreadable). A scanner crash is reported as `SCANNER_ERROR`, never as a clean file.

### Exit codes

| Code | Meaning |
| --- | --- |
| 3 | at least one new `CRITICAL` finding |
| 2 | at least one new `REVIEW` finding |
| 1 | no findings, but files were skipped or the scanner hit an error |
| 0 | nothing to report |

### Severity

`CRITICAL` means the file shows a pattern used in real attacks (a validated executable after the weights, a
download-and-run command in a template). `REVIEW` means a person should look. `INFO` is context only. The full
list of finding codes is in [docs/CHECKS.md](docs/CHECKS.md).

## What it checks

| Target | Checks |
| --- | --- |
| GGUF (found by magic bytes, so Ollama blobs without an extension are included) | bytes after the last tensor (validated PE, ELF and Mach-O headers, entropy, size); non-zero header padding; gaps and overlaps between tensors; large byte arrays or strings in metadata; chat template and metadata strings |
| GGUF with a tensor type the tool does not know | fail-closed: scans the last tensor for executables and otherwise reports `GGUF_UNVERIFIED_TAIL` instead of staying silent |
| safetensors | file size against the header, `__metadata__` strings, executables after the data |
| Ollama store | manifests; `template`, `system`, `params` and `messages` layers; blob digests; blobs labelled with the model name |
| Hugging Face cache | symlinked snapshots followed once per real file; `chat_template.jinja`, `tokenizer_config.json`, `config.json` `auto_map`; scripts, executables and pickle-capable files next to model files |
| Template and metadata text | `powershell`, `iex`, `iwr`, `curl ... \| sh`, `certutil`, `pip install`, ... ; commands that only appear after removing zero-width characters or joining `'pow'+'ershell'`; base64 that decodes to a command; long encoded blobs; bidirectional control characters; agent-hijack phrasing |

Plain URLs and the zero-width characters some templates use to neutralise special tokens are reported as `INFO`
only. Real templates with both (for example `replace('<|im_start|>', '<\u200b|im_start|>')`) are not flagged.

## Baseline

```bash
python3 gguf_vet.py --baseline vetted.json --update-baseline ~/models   # record what you reviewed
python3 gguf_vet.py --baseline vetted.json ~/models                     # later: only changes and new findings
```

The baseline stores, per file, the header hash, size, template hash (and sha256 with `--hash`) plus the finding
codes you acknowledged. A later run reports `SIZE_CHANGED_SINCE_BASELINE`, `HEADER_CHANGED_SINCE_BASELINE`,
`TEMPLATE_CHANGED_SINCE_BASELINE` and `CONTENT_CHANGED_SINCE_BASELINE`, which catches a file edited after you vetted
it. `CRITICAL` findings can never be acknowledged. `--update-baseline` acknowledges every `REVIEW` and `INFO`
finding of the current run, so read the report first.

## Using gguf-radar as a second opinion

Pass `--radar PATH` (or set `GGUF_RADAR`, or put `gguf-radar` on `PATH`). gguf-vet runs it once per file, with an
explicit path, an empty working directory, a minimal environment and a timeout, and maps its verdict to a finding:
`MALICIOUS` is `CRITICAL`; `SUSPICIOUS` is `REVIEW` with a tag (`zero_scale`, `template_syntax`,
`template_conditional`, `overlay`); `ERROR` is `REVIEW`. gguf-radar is not required.

## Tests

```bash
python3 -m unittest -v test_gguf_vet
```

The tests build small synthetic files: clean, vocabulary-only, appended executable with known and unknown tensor
types, truncated, malformed, poisoned and obfuscated templates, baseline changes, an Ollama store with a poisoned
template layer, safetensors with trailing data, and a Hugging Face cache with symlinks.

## Limits

- It is a heuristic scanner. A clean result is not a guarantee.
- It does not look for data hidden inside the weights (low bits of F16, bytes under a zero scale). Use gguf-radar
  for zero-scale blocks.
- Template analysis is pattern based. A carefully written template can avoid the patterns.
- A model can be trained to misbehave without any change to the file structure.
- It does not check provenance against the publisher. `--hash` and the baseline tell you a file is unchanged since
  you vetted it, not that it is the file the author published.
- Weights are never decoded, so quantization problems are out of scope.

## Security notes

gguf-vet reads untrusted files, so it is written to fail closed: bounded reads, bounded array and string sizes,
no `eval`, no `pickle`, no template rendering, no network access. Subprocesses (only gguf-radar, if you ask for it)
get an argument list, never a shell.

## License

MIT, see [LICENSE](LICENSE).
