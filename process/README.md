# CVE-2026-142228 backport to httpx 0.29.0

Decompression bomb (data amplification): a small, highly compressed response
could decode into a lot of memory at once, and `iter_bytes(chunk_size=...)` only
split the output after it was all in memory. The fix comes from encode/httpx
PR #3889 and PR #3907, which are still open: there is no merged upstream fix.
Where upstream needs a newer or a different library, this backport follows the
sealed urllib3 (CVE-2025-66471) and changes no dependency.

## Upstream commits ported

| Commit | What it does | Status |
|--------|--------------|--------|
| f203941 | Decode gzip/deflate/br in bounded 256 KiB steps; `ContentDecoder.decode` yields chunks; `MultiDecoder` passes each chunk down the chain | Applied, minus the `pyproject.toml` hunk; Brotli is bounded only when the installed Brotli can bound a step, see below |
| 0fc84c9 | Reject responses with more than five content encodings | Applied as-is |
| 945fa1e | Streaming requests close followed redirect and authentication challenge responses without decoding them | Re-implemented, see below |
| 47adc23 | Close the inner async generators when `aiter_raw` stops early | Applied as-is; `aiter_bytes` closes the `aiter_raw` generator the same way |
| 76d4342 | Decode zstd in bounded steps | Re-implemented on `zstandard`, see below |

## Hunks left out

- **f203941 `pyproject.toml`** (`brotli>=1.2.0`, `brotlicffi>=1.2.0.0` in the
  `brotli` extra) and **the guard that treats an older Brotli as not installed**:
  left out, as the floor changes the wheel's `Requires-Dist` and the guard would
  stop decoding `br`, and advertising it in `Accept-Encoding`, for every installed
  Brotli older than 1.2.
- **f203941 / 76d4342 `README.md`, `docs/index.md`, `docs/quickstart.md`**:
  documentation only.
- **76d4342 `pyproject.toml`** (`zstandard>=0.18.0` replaced by
  `backports.zstd>=1.0.0; python_version < '3.14'`), **`requirements.txt`** and the
  switch from `zstandard` to `compression.zstd` / `backports.zstd`: left out, as it
  changes `Requires-Dist` and would stop zstd decoding for users who have only the
  `zstandard` package installed.
- **945fa1e's way of closing followed responses unread**: replaced, see below.

## Brotli

Brotli and brotlicffi 1.2 added `output_buffer_limit`, together with
`Decompressor.can_accept_more_data`. When the installed Brotli has them, each
decompression step is bounded to `DECOMPRESSION_CHUNK_SIZE` as in f203941. An
older Brotli cannot bound a step, so `BrotliDecoder` decodes as in 0.29.0, without
a bound, and httpx warns once with a `DependencyWarning`, as the sealed urllib3
does. `Requires-Dist` is unchanged, so an install with Brotli older than 1.2.0 gets
that warning and no bomb limit for `br`. gzip, deflate and zstd are bounded
whichever Brotli is installed.

## zstd

`zstandard`'s `decompressobj().decompress()` has no `max_length`, so it decompresses
everything it is fed. A zstd block decodes to 128 KiB at most, so `ZStandardDecoder`
feeds it one block at a time: `_ZstdBlockSplitter` follows the frame structure of
RFC 8878 to say how many bytes make up the next block. The splitter is adapted from
the one in the sealed urllib3 (2.5.0+sp1). Splitting is advisory: if it were to
disagree with the stream, it could change how much is decompressed at once, never
the decompressed data. Multi-frame and skippable-frame handling, and the
incomplete-data error of `flush`, are kept. No dependency changes.

## Followed redirect and authentication challenge responses

A streaming request read each redirect or authentication challenge response that it
followed in full, decoded it, and kept it in `response.history`. 945fa1e closes them
unread, which makes `.content` of every followed response raise `ResponseNotRead`
(unless a hook read it). Here they are still read and decoded as before, but
`_read_followed_response` keeps at most 1 MiB (`_MAX_FOLLOWED_BODY_BYTES`) of the
decoded body. A body that decodes to more is closed unread, and only its `.content`
raises `ResponseNotRead`. Hook-read and partly read responses are left as they are.

## Decoders written for 0.29.0

`ContentDecoder.decode` yields chunks, as in f203941. A decoder written for 0.29.0,
which returns the decoded bytes, keeps working: `_as_chunks` accepts either, without
the bound.

## Tests

- From f203941: `test_highly_compressed_content_decodes_in_bounded_chunks` (gzip,
  deflate, gzip on gzip, and the Brotli cases that need Brotli 1.2), the zstd frame
  tests (frames across chunks, truncated frames, skippable frames, exactly one step)
  and `test_zstd_decompression_steps_are_bounded`.
- From 0fc84c9: `test_at_most_five_content_encodings`.
- Added: `test_brotli_without_output_limit_decodes_and_warns_once`,
  `test_decoder_returning_bytes_is_still_supported`, and the streaming redirect and
  authentication tests for the bounded read (small bodies stay readable, large
  ones are closed unread and reading stops early).
- With pytest's `filterwarnings = error`, the first `br` response fails on Brotli
  older than 1.2.0, because of the warning; the legs run with a current Brotli.

# CVE-2026-142229 backport to httpx 0.29.0

Content-Encoding layer count (allocation without limits): a response with a
huge `Content-Encoding` header, or many `Content-Encoding` fields, was split
into one list element per comma before any check ran, and empty or unknown
elements never counted towards the five-decoder limit of 0fc84c9. The fix
comes from encode/httpx commit 31bac428 (PR #3922).

## Upstream commits ported

| Commit | What it does | Status |
|--------|--------------|--------|
| 31bac428 / PR #3922 | `Response._get_content_decoder` counts the Content-Encoding layers (commas + 1 per field) before splitting the values, and raises `DecodingError("Too many Content-Encoding layers")` when there are more than five; the values are then split lazily | Applied on top of 0fc84c9 (CVE-2026-142228), see below |

## Adaptation

- 31bac428 was written against a tree without 0fc84c9. Here the new pre-split
  bound sits above 0fc84c9's `MAX_CONTENT_ENCODINGS` decoder-count check,
  which is kept. The bound uses the existing `MAX_CONTENT_ENCODINGS` (5)
  constant instead of a literal `5`, and passes `request=self._request` like
  the existing `DecodingError` raise in the same method. `DecodingError` was
  already imported by 0fc84c9.
- 0fc84c9's `test_at_most_five_content_encodings` accepted
  `gzip, gzip, gzip, gzip, gzip, foo,` (seven list elements). Empty and
  unknown elements now count as layers, so that header is now rejected; the
  test's first header is trimmed to `gzip, gzip, gzip, gzip, gzip` and its
  comment updated.

## Tests

- Ported from PR #3922 (the annotated version of 31bac428's test):
  `test_content_encoding_layer_limit`.
- Added: `test_content_encoding_layer_limit_counts_unknown_and_empty_elements`
  (100 000 empty elements, 100 000 unknown elements, six unknown fields, six
  empty fields), which 0fc84c9 alone did not reject.
