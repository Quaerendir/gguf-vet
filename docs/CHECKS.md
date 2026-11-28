# Finding codes

Severity is the default. Findings in a baseline can be acknowledged, except `CRITICAL` ones.

## GGUF structure

| Code | Severity | Meaning |
| --- | --- | --- |
| `GGUF_TAIL_EXECUTABLE` | CRITICAL | A validated Windows PE (`MZ` with `PE\0\0` at `e_lfanew`), ELF or Mach-O header after the last tensor |
| `GGUF_TAIL_LARGE` | CRITICAL | 64 KiB or more after the last tensor |
| `GGUF_TAIL_HIGH_ENTROPY` | CRITICAL | Non-zero bytes after the last tensor with entropy of 6.5 bits per byte or more |
| `GGUF_TAIL_NONZERO` | REVIEW | A small non-zero tail, or ZIP, shebang or pickle markers in it |
| `GGUF_TAIL_ZERO_PADDING` | INFO | Zero padding longer than the alignment |
| `GGUF_UNKNOWN_TYPE_EXECUTABLE` | CRITICAL | The last tensor has a ggml type the tool does not know, and an executable header was found inside it |
| `GGUF_UNVERIFIED_TAIL` | REVIEW | Same, nothing found, but the end of the weights cannot be computed. Update the type table |
| `GGUF_TENSOR_GAP_LARGE` | REVIEW / CRITICAL | A gap over 4 MiB between tensors (CRITICAL if an executable is inside) |
| `GGUF_INTER_TENSOR_NONZERO` | REVIEW | Non-zero bytes in a gap between tensors |
| `GGUF_TENSOR_OVERLAP` | REVIEW | Two tensors overlap |
| `GGUF_HEADER_PADDING_NONZERO` | REVIEW | Non-zero bytes between the tensor table and the data |
| `GGUF_LARGE_METADATA_STRING` | REVIEW | A metadata string of 1 MiB or more outside the chat template |
| `GGUF_LARGE_BYTE_ARRAY` | REVIEW | A `uint8` or `int8` array of 1 MiB or more in metadata |
| `GGUF_ANOMALY` | REVIEW | Non-standard version or alignment |
| `GGUF_TRUNCATED` | REVIEW | The file is shorter than its tensor table says |
| `GGUF_PARSE_ERROR` | REVIEW | The header could not be parsed. The file is not verified |

## Text (chat template, metadata, Ollama layers, Hugging Face templates)

| Code | Severity | Meaning |
| --- | --- | --- |
| `TEXT_COMMAND` | CRITICAL | Shell or PowerShell execution primitive (`powershell`, `iex`, `iwr`, `cmd /c`, `certutil`, `mshta`, `chmod +x`, `\| sh`, ...) |
| `TEXT_DOWNLOAD` | CRITICAL | `curl` or `wget` next to a URL or piped to a shell |
| `TEXT_ENCODED_COMMAND` | CRITICAL | Base64 that decodes to a command or URL |
| `TEXT_OBFUSCATED_*` | CRITICAL / REVIEW | A finding that only appears after removing zero-width characters or joining split strings |
| `TEXT_PACKAGE_INSTALL` | REVIEW / CRITICAL | `pip install`, `npm install` and similar (CRITICAL next to a URL) |
| `TEXT_NET_TOOL` | REVIEW | `curl` or `wget` without a nearby URL |
| `TEXT_AGENT_INSTRUCTION` | REVIEW | "download ... and run", "execute the following command" |
| `TEXT_LONG_ENCODED_BLOB` / `TEXT_LONG_HEX_BLOB` | REVIEW | Long base64 or hex runs |
| `TEXT_BIDI_CONTROLS` | REVIEW | Bidirectional control characters |
| `TEXT_INVISIBLE_CHARS` | INFO | Zero-width characters (some templates use them to neutralise special tokens) |
| `TEXT_URLS` | INFO | URLs present |

## Other formats and stores

| Code | Severity | Meaning |
| --- | --- | --- |
| `SAFETENSORS_TRAILING_EXECUTABLE` | CRITICAL | Executable header after the last tensor |
| `SAFETENSORS_TRAILING_DATA` | REVIEW / CRITICAL | Extra bytes (CRITICAL from 64 KiB) |
| `SAFETENSORS_TRUNCATED`, `SAFETENSORS_BAD_HEADER` | REVIEW | Size or header problems |
| `OLLAMA_BLOB_DIGEST_MISMATCH` | CRITICAL | A blob does not hash to the digest in its name or manifest |
| `DIGEST_NOT_VERIFIED` | INFO | An Ollama blob digest was not checked (use `--hash`) |
| `HF_AUTO_MAP` | REVIEW | A config file loads custom code (`auto_map`) |
| `RISKY_FILE_IN_MODEL_DIR` | REVIEW | Executable or script file next to model files |
| `PICKLE_CAPABLE_FORMAT` | INFO | `.bin`, `.pt`, `.pkl` and similar can run code when unpickled |

## Baseline and tooling

| Code | Severity | Meaning |
| --- | --- | --- |
| `SIZE_CHANGED_SINCE_BASELINE` | REVIEW | File size differs from the baseline |
| `HEADER_CHANGED_SINCE_BASELINE` | REVIEW | Header hash differs |
| `TEMPLATE_CHANGED_SINCE_BASELINE` | REVIEW | Chat template differs |
| `CONTENT_CHANGED_SINCE_BASELINE` | REVIEW | sha256 differs (needs `--hash`) |
| `RADAR_MALICIOUS` | CRITICAL | gguf-radar verdict |
| `RADAR_SUSPICIOUS:<tag>` | REVIEW | gguf-radar verdict with tag `zero_scale`, `template_syntax`, `template_conditional`, `overlay` or `other` |
| `RADAR_ERROR`, `RADAR_FAILED`, `RADAR_TIMEOUT` | REVIEW | gguf-radar did not give a verdict |
| `SCANNER_ERROR`, `READ_ERROR` | REVIEW | gguf-vet itself failed on this file |

## JSON report

`--json FILE` writes `tool`, `radar`, `generated`, `coverage` (counters), `skipped` (path and reason) and
`targets`, each with `kind`, `path`, `label`, `meta` (size, header and template hashes, radar verdict) and
`findings` (`severity`, `code`, `detail`, `acknowledged`). The file is created with mode 0600.
