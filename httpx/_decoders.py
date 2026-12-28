"""
Handlers for Content-Encoding.

See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Encoding
"""

from __future__ import annotations

import codecs
import io
import typing
import warnings
import zlib

from ._exceptions import DecodingError

# Brotli support is optional
try:
    # The C bindings in `brotli` are recommended for CPython.
    import brotli
except ImportError:  # pragma: no cover
    try:
        # The CFFI bindings in `brotlicffi` are recommended for PyPy
        # and other environments.
        import brotlicffi as brotli
    except ImportError:
        brotli = None

# `output_buffer_limit`, which bounds the output of a Brotli decompression step, arrived
# with Brotli 1.2, together with `can_accept_more_data`. An older Brotli keeps decoding as
# before, without the bound, instead of being switched off.
_BROTLI_CAN_BOUND_OUTPUT = brotli is not None and hasattr(
    brotli.Decompressor, "can_accept_more_data"
)
_UNBOUNDED_BROTLI_WARNED = False


# Zstandard support is optional
try:
    import zstandard
except ImportError:  # pragma: no cover
    zstandard = None  # type: ignore


class DependencyWarning(UserWarning):
    """
    An installed dependency is too old for a safeguard of httpx to work.
    """


def _warn_about_unbounded_brotli() -> None:
    global _UNBOUNDED_BROTLI_WARNED
    if _UNBOUNDED_BROTLI_WARNED:
        return
    _UNBOUNDED_BROTLI_WARNED = True
    warnings.warn(
        "Brotli older than 1.2.0 can't limit the output of a decompression step, so "
        "'br' responses are decompressed without a bound. Upgrade brotli or "
        "brotlicffi to 1.2.0 or later.",
        DependencyWarning,
        stacklevel=3,
    )


# Each decompression step outputs about this many bytes at most, so that a small
# but highly compressed response can't expand into a lot of memory at once.
DECOMPRESSION_CHUNK_SIZE = 256 * 1024

# Each content encoding adds a decoder, and no real server applies more than this.
MAX_CONTENT_ENCODINGS = 5


def _as_chunks(result: typing.Any) -> typing.Iterable[bytes]:
    # A decoder written for httpx 0.29.0 returns the decoded bytes, not an iterator of
    # chunks. Keep accepting it, without the bound, so existing decoders keep working.
    return (result,) if isinstance(result, (bytes, bytearray)) else result


class ContentDecoder:
    def decode(self, data: bytes) -> typing.Iterator[bytes]:
        raise NotImplementedError()  # pragma: no cover

    def flush(self) -> bytes:
        raise NotImplementedError()  # pragma: no cover


class IdentityDecoder(ContentDecoder):
    """
    Handle unencoded data.
    """

    def decode(self, data: bytes) -> typing.Iterator[bytes]:
        yield data

    def flush(self) -> bytes:
        return b""


class DeflateDecoder(ContentDecoder):
    """
    Handle 'deflate' decoding.

    See: https://stackoverflow.com/questions/1838699
    """

    def __init__(self) -> None:
        self.first_attempt = True
        self.decompressor = zlib.decompressobj()

    def decode(self, data: bytes) -> typing.Iterator[bytes]:
        while True:
            was_first_attempt = self.first_attempt
            self.first_attempt = False
            try:
                output = self.decompressor.decompress(data, DECOMPRESSION_CHUNK_SIZE)
            except zlib.error as exc:
                if was_first_attempt:
                    self.decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                    continue
                raise DecodingError(str(exc)) from exc
            if output:
                yield output
            if len(output) < DECOMPRESSION_CHUNK_SIZE:
                return
            data = self.decompressor.unconsumed_tail

    def flush(self) -> bytes:
        try:
            return self.decompressor.flush()
        except zlib.error as exc:  # pragma: no cover
            raise DecodingError(str(exc)) from exc


class GZipDecoder(ContentDecoder):
    """
    Handle 'gzip' decoding.

    See: https://stackoverflow.com/questions/1838699
    """

    def __init__(self) -> None:
        self.decompressor = zlib.decompressobj(zlib.MAX_WBITS | 16)

    def decode(self, data: bytes) -> typing.Iterator[bytes]:
        while True:
            try:
                output = self.decompressor.decompress(data, DECOMPRESSION_CHUNK_SIZE)
            except zlib.error as exc:
                raise DecodingError(str(exc)) from exc
            if output:
                yield output
            if len(output) < DECOMPRESSION_CHUNK_SIZE:
                return
            data = self.decompressor.unconsumed_tail

    def flush(self) -> bytes:
        try:
            return self.decompressor.flush()
        except zlib.error as exc:  # pragma: no cover
            raise DecodingError(str(exc)) from exc


class BrotliDecoder(ContentDecoder):
    """
    Handle 'brotli' decoding.

    Requires `pip install brotlipy`. See: https://brotlipy.readthedocs.io/
        or   `pip install brotli`. See https://github.com/google/brotli
    Supports both 'brotlipy' and 'Brotli' packages since they share an import
    name. The top branches are for 'brotlipy' and bottom branches for 'Brotli'
    """

    def __init__(self) -> None:
        if brotli is None:  # pragma: no cover
            raise ImportError(
                "Using 'BrotliDecoder', but neither of the 'brotlicffi' or 'brotli' "
                "packages have been installed. "
                "Make sure to install httpx using `pip install httpx[brotli]`."
            ) from None

        if not _BROTLI_CAN_BOUND_OUTPUT:
            _warn_about_unbounded_brotli()

        self.decompressor = brotli.Decompressor()
        self.seen_data = False
        self._decompress: typing.Callable[..., bytes]
        if hasattr(self.decompressor, "decompress"):
            # The 'brotlicffi' package.
            self._decompress = self.decompressor.decompress  # pragma: no cover
        else:
            # The 'brotli' package.
            self._decompress = self.decompressor.process  # pragma: no cover

    def decode(self, data: bytes) -> typing.Iterator[bytes]:
        if not data:
            return
        self.seen_data = True
        if not _BROTLI_CAN_BOUND_OUTPUT:
            try:
                yield self._decompress(data)
            except brotli.error as exc:
                raise DecodingError(str(exc)) from exc
            return
        while True:
            try:
                output = self._decompress(
                    data, output_buffer_limit=DECOMPRESSION_CHUNK_SIZE
                )
            except brotli.error as exc:
                raise DecodingError(str(exc)) from exc
            if output:
                yield output
            if len(output) < DECOMPRESSION_CHUNK_SIZE:
                return
            data = b""

    def flush(self) -> bytes:
        if not self.seen_data:
            return b""
        try:
            if hasattr(self.decompressor, "finish"):
                # Only available in the 'brotlicffi' package.

                # As the decompressor decompresses eagerly, this
                # will never actually emit any data. However, it will potentially throw
                # errors if a truncated or damaged data stream has been used.
                self.decompressor.finish()  # pragma: no cover
            return b""
        except brotli.error as exc:  # pragma: no cover
            raise DecodingError(str(exc)) from exc


# The `zstandard` package can't bound the output of a decompression step, so a
# splitter (adapted from the one in the sealed urllib3) cuts the input into zstd blocks.
_ZSTD_MAGIC_NUMBER = 0xFD2FB528
_ZSTD_SKIPPABLE_MAGIC_MIN = 0x184D2A50
_ZSTD_SKIPPABLE_MAGIC_MAX = 0x184D2A5F
_ZSTD_FCS_FIELD_SIZE = (0, 2, 4, 8)
_ZSTD_DID_FIELD_SIZE = (0, 1, 2, 4)

class _ZstdBlockSplitter:
    """Follows the structure of a Zstandard stream to split it into blocks.

    The 'zstandard' package cannot limit the size of a single
    decompression step: ``ZstdDecompressor().decompressobj()``
    returns an object whose ``decompress()`` takes no ``max_length``
    argument, so it decompresses everything it is fed. Since a
    Zstandard block expands to at most 128 KiB, feeding the
    decompressor one block at a time keeps the amount of data
    decompressed in a single step bounded, and decompression can be
    stopped as soon as enough data has been produced.

    Splitting is advisory only. The decompressor accepts input split
    at arbitrary boundaries, so a mismatch between this splitter and
    the actual stream can affect how much data is decompressed at
    once, but never the decompressed data itself.
    """

    _MAGIC = 0
    _FRAME_HEADER = 1
    _BLOCK_HEADER = 2
    _SKIPPABLE_SIZE = 3
    _CHECKSUM = 4
    _PAYLOAD = 5
    _DESYNCED = 6
    _HEADER_SIZES = {
        _MAGIC: 4,
        _FRAME_HEADER: 1,
        _BLOCK_HEADER: 3,
        _SKIPPABLE_SIZE: 4,
        _CHECKSUM: 4,
    }

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        """Rewind the splitter to the beginning of a frame."""
        self._state = self._MAGIC
        self._needed = self._HEADER_SIZES[self._MAGIC]
        self._header = b""
        self._remaining = 0
        self._produces_output = False
        self._next_state = self._MAGIC
        self._has_checksum = False

    def allow(self, data: bytes | bytearray) -> int:
        """Return how many leading bytes of ``data`` may be fed at once."""
        if not data:
            return 0
        pos = 0
        size = len(data)
        while pos < size:
            if self._state == self._DESYNCED:
                # The stream does not look like Zstandard data. The
                # decompressor is going to reject it anyway.
                return size
            if self._state == self._PAYLOAD:
                taken = min(self._remaining, size - pos)
                self._remaining -= taken
                pos += taken
                if self._remaining:
                    break
                produces_output = self._produces_output
                self._enter(self._next_state)
                if produces_output and pos:
                    # A whole block has been collected.
                    break
                continue
            # Header bytes produce no output, they can always be fed.
            taken = min(self._needed - len(self._header), size - pos)
            self._header += data[pos : pos + taken]
            pos += taken
            if len(self._header) < self._needed:
                break
            self._parse_header()
        return pos

    def _enter(self, state: int, remaining: int = 0) -> None:
        self._state = state
        self._header = b""
        self._needed = self._HEADER_SIZES.get(state, 0)
        self._remaining = remaining

    def _parse_header(self) -> None:
        header = self._header
        if self._state == self._MAGIC:
            magic = int.from_bytes(header, "little")
            if magic == _ZSTD_MAGIC_NUMBER:
                self._enter(self._FRAME_HEADER)
            elif (
                _ZSTD_SKIPPABLE_MAGIC_MIN <= magic <= _ZSTD_SKIPPABLE_MAGIC_MAX
            ):
                self._enter(self._SKIPPABLE_SIZE)
            else:
                self._state = self._DESYNCED
        elif self._state == self._FRAME_HEADER:
            descriptor = header[0]
            content_size_flag = descriptor >> 6
            single_segment = (descriptor >> 5) & 1
            self._has_checksum = bool((descriptor >> 2) & 1)
            content_size = _ZSTD_FCS_FIELD_SIZE[content_size_flag]
            if not content_size_flag and single_segment:
                content_size = 1
            total = (
                1
                + (0 if single_segment else 1)
                + _ZSTD_DID_FIELD_SIZE[descriptor & 3]
                + content_size
            )
            if len(header) < total:
                # The rest of the frame header is yet to be read.
                self._needed = total
            else:
                self._enter(self._BLOCK_HEADER)
        elif self._state == self._BLOCK_HEADER:
            value = int.from_bytes(header, "little")
            block_type = (value >> 1) & 3
            if block_type == 3:
                # Reserved block type, the stream is invalid.
                self._state = self._DESYNCED
                return
            if value & 1:  # Last_Block
                self._next_state = (
                    self._CHECKSUM if self._has_checksum else self._MAGIC
                )
            else:
                self._next_state = self._BLOCK_HEADER
            self._produces_output = True
            # An RLE block is a single byte, other blocks are as
            # long as the size field says.
            self._enter(self._PAYLOAD, 1 if block_type == 1 else value >> 3)
        elif self._state == self._SKIPPABLE_SIZE:
            self._next_state = self._MAGIC
            self._produces_output = False
            self._enter(self._PAYLOAD, int.from_bytes(header, "little"))
        else:  # self._CHECKSUM
            self._enter(self._MAGIC)


class ZStandardDecoder(ContentDecoder):
    """
    Handle 'zstd' RFC 8878 decoding.

    Requires `pip install zstandard`.
    Can be installed as a dependency of httpx using `pip install httpx[zstd]`.
    """

    # inspired by the ZstdDecoder implementation in urllib3
    def __init__(self) -> None:
        if zstandard is None:  # pragma: no cover
            raise ImportError(
                "Using 'ZStandardDecoder', ..."
                "Make sure to install httpx using `pip install httpx[zstd]`."
            ) from None

        self.decompressor = zstandard.ZstdDecompressor().decompressobj()
        self._splitter = _ZstdBlockSplitter()
        # Compressed data that has not been passed to the decompressor yet.
        self._unfed = bytearray()
        self.at_valid_eof = True

    def decode(self, data: bytes) -> typing.Iterator[bytes]:
        assert zstandard is not None
        if not data:
            return
        self.at_valid_eof = False
        self._unfed += data
        output = bytearray()
        # The decompressor is passed one block at a time, as a block decodes to at most
        # 128 KiB, so each decompression step is bounded.
        while self._unfed or (self.decompressor.eof and self.decompressor.unused_data):
            if self.decompressor.eof:
                # A decompressor stops at the end of a frame, and a response may hold
                # several, so a new one decodes whatever follows.
                unused_data = self.decompressor.unused_data
                self.decompressor = zstandard.ZstdDecompressor().decompressobj()
                self._splitter.reset()
                if unused_data:
                    self._unfed[:0] = unused_data
            step = self._splitter.allow(self._unfed)
            block = bytes(self._unfed[:step])
            del self._unfed[:step]
            try:
                output += self.decompressor.decompress(block)
            except zstandard.ZstdError as exc:
                raise DecodingError(str(exc)) from exc
            while len(output) >= DECOMPRESSION_CHUNK_SIZE:
                yield bytes(output[:DECOMPRESSION_CHUNK_SIZE])
                del output[:DECOMPRESSION_CHUNK_SIZE]
        self.at_valid_eof = self.decompressor.eof and not self.decompressor.unused_data
        if output:
            yield bytes(output)

    def flush(self) -> bytes:
        if not self.at_valid_eof:
            raise DecodingError("Zstandard data is incomplete")
        return b""


class MultiDecoder(ContentDecoder):
    """
    Handle the case where multiple encodings have been applied.
    """

    def __init__(self, children: typing.Sequence[ContentDecoder]) -> None:
        """
        'children' should be a sequence of decoders in the order in which
        each was applied.
        """
        # Note that we reverse the order for decoding.
        self.children = list(reversed(children))

    def decode(self, data: bytes) -> typing.Iterator[bytes]:
        return self._decode(data, 0)

    def _decode(self, data: bytes, index: int) -> typing.Iterator[bytes]:
        if index == len(self.children):
            yield data
            return
        # Pass each chunk through the remaining decoders before decoding the
        # next one, so that each decoder holds at most one chunk at a time.
        for chunk in _as_chunks(self.children[index].decode(data)):
            yield from self._decode(chunk, index + 1)

    def flush(self) -> bytes:
        data = b""
        for child in self.children:
            data = b"".join(_as_chunks(child.decode(data))) + child.flush()
        return data


class ByteChunker:
    """
    Handles returning byte content in fixed-size chunks.
    """

    def __init__(self, chunk_size: int | None = None) -> None:
        self._buffer = io.BytesIO()
        self._chunk_size = chunk_size

    def decode(self, content: bytes) -> list[bytes]:
        if self._chunk_size is None:
            return [content] if content else []

        self._buffer.write(content)
        if self._buffer.tell() >= self._chunk_size:
            value = self._buffer.getvalue()
            chunks = [
                value[i : i + self._chunk_size]
                for i in range(0, len(value), self._chunk_size)
            ]
            if len(chunks[-1]) == self._chunk_size:
                self._buffer.seek(0)
                self._buffer.truncate()
                return chunks
            else:
                self._buffer.seek(0)
                self._buffer.write(chunks[-1])
                self._buffer.truncate()
                return chunks[:-1]
        else:
            return []

    def flush(self) -> list[bytes]:
        value = self._buffer.getvalue()
        self._buffer.seek(0)
        self._buffer.truncate()
        return [value] if value else []


class TextChunker:
    """
    Handles returning text content in fixed-size chunks.
    """

    def __init__(self, chunk_size: int | None = None) -> None:
        self._buffer = io.StringIO()
        self._chunk_size = chunk_size

    def decode(self, content: str) -> list[str]:
        if self._chunk_size is None:
            return [content] if content else []

        self._buffer.write(content)
        if self._buffer.tell() >= self._chunk_size:
            value = self._buffer.getvalue()
            chunks = [
                value[i : i + self._chunk_size]
                for i in range(0, len(value), self._chunk_size)
            ]
            if len(chunks[-1]) == self._chunk_size:
                self._buffer.seek(0)
                self._buffer.truncate()
                return chunks
            else:
                self._buffer.seek(0)
                self._buffer.write(chunks[-1])
                self._buffer.truncate()
                return chunks[:-1]
        else:
            return []

    def flush(self) -> list[str]:
        value = self._buffer.getvalue()
        self._buffer.seek(0)
        self._buffer.truncate()
        return [value] if value else []


class TextDecoder:
    """
    Handles incrementally decoding bytes into text
    """

    def __init__(self, encoding: str = "utf-8") -> None:
        self.decoder = codecs.getincrementaldecoder(encoding)(errors="replace")

    def decode(self, data: bytes) -> str:
        return self.decoder.decode(data)

    def flush(self) -> str:
        return self.decoder.decode(b"", True)


class LineDecoder:
    """
    Handles incrementally reading lines from text.

    Has the same behaviour as the stdllib splitlines,
    but handling the input iteratively.
    """

    def __init__(self) -> None:
        self.buffer: list[str] = []
        self.trailing_cr: bool = False

    def decode(self, text: str) -> list[str]:
        # See https://docs.python.org/3/library/stdtypes.html#str.splitlines
        NEWLINE_CHARS = "\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"

        # We always push a trailing `\r` into the next decode iteration.
        if self.trailing_cr:
            text = "\r" + text
            self.trailing_cr = False
        if text.endswith("\r"):
            self.trailing_cr = True
            text = text[:-1]

        if not text:
            # NOTE: the edge case input of empty text doesn't occur in practice,
            # because other httpx internals filter out this value
            return []  # pragma: no cover

        trailing_newline = text[-1] in NEWLINE_CHARS
        lines = text.splitlines()

        if len(lines) == 1 and not trailing_newline:
            # No new lines, buffer the input and continue.
            self.buffer.append(lines[0])
            return []

        if self.buffer:
            # Include any existing buffer in the first portion of the
            # splitlines result.
            lines = ["".join(self.buffer) + lines[0]] + lines[1:]
            self.buffer = []

        if not trailing_newline:
            # If the last segment of splitlines is not newline terminated,
            # then drop it from our output and start a new buffer.
            self.buffer = [lines.pop()]

        return lines

    def flush(self) -> list[str]:
        if not self.buffer and not self.trailing_cr:
            return []

        lines = ["".join(self.buffer)]
        self.buffer = []
        self.trailing_cr = False
        return lines


SUPPORTED_DECODERS = {
    "identity": IdentityDecoder,
    "gzip": GZipDecoder,
    "deflate": DeflateDecoder,
    "br": BrotliDecoder,
    "zstd": ZStandardDecoder,
}


if brotli is None:
    SUPPORTED_DECODERS.pop("br")  # pragma: no cover
if zstandard is None:
    SUPPORTED_DECODERS.pop("zstd")  # pragma: no cover
