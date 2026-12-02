from __future__ import annotations

import struct
from typing import Final, cast

from dissect.util.compression import lz4, lzxpress, lzxpress9, sevenbit
from dissect.util.hash import crc32c, crc64c

from dissect.database.ese.c_ese import COMPRESSION_SCHEME

_H: Final = struct.Struct("<H")
_I: Final = struct.Struct("<I")

_XPRESS_HEADER_SIZE: Final = 3
"""Scheme byte + u16 LE uncompressed size."""

_XPRESS9_HEADER_SIZE: Final = 5
"""Scheme byte + u32 LE plaintext CRC-32C (``Xpress9Header``)."""

_XPRESS10_HEADER: Final = struct.Struct("<BHIQ")
_XPRESS10_HEADER_SIZE: Final = 15
"""Scheme byte + u16 LE size + u32 LE CRC-32C + u64 LE CRC-64 (``Xpress10Header``)."""

_LZ4_HEADER: Final = struct.Struct("<BH")
_LZ4_HEADER_SIZE: Final = 3
"""Scheme byte + u16 LE uncompressed size (``Lz4Header``)."""


def decompress(buf: bytes, *, verify: bool = True) -> bytes:
    """Decompress the given bytes according to the encoded compression scheme.

    Handles all seven ESE record compression formats:
    ``COMPRESS_7BITASCII`` (0x1), ``COMPRESS_7BITUNICODE`` (0x2),
    ``COMPRESS_XPRESS`` (0x3), ``COMPRESS_SCRUB`` (0x4),
    ``COMPRESS_XPRESS9`` (0x5), ``COMPRESS_XPRESS10`` (0x6),
    and ``COMPRESS_LZ4`` (0x7).

    Args:
        buf: The compressed bytes to decompress.
        verify: When True, verify integrity checks on formats that carry them:
            decoded-size match for XPRESS, CRC-32C for XPRESS9, CRC-64 and
            CRC-32C for XPRESS10. LZ4 has no checksum. When False, skip all
            integrity checks for speed or corrupt-data recovery.

    Raises:
        ValueError: If the buffer is a SCRUB erase marker or an integrity
            check fails (when ``verify`` is True).
    """
    identifier = buf[0] >> 3

    if identifier == COMPRESSION_SCHEME.COMPRESS_7BITASCII:
        return sevenbit.decompress(buf[1:])

    if identifier == COMPRESSION_SCHEME.COMPRESS_7BITUNICODE:
        return sevenbit.decompress(buf[1:], wide=True)

    if identifier == COMPRESSION_SCHEME.COMPRESS_XPRESS:
        return _decompress_xpress(buf, verify=verify)

    if identifier == COMPRESSION_SCHEME.COMPRESS_SCRUB:
        raise ValueError("Record is a SCRUB erase marker: no plaintext is recoverable")

    if identifier == COMPRESSION_SCHEME.COMPRESS_XPRESS9:
        return _decompress_xpress9(buf, verify=verify)

    if identifier == COMPRESSION_SCHEME.COMPRESS_XPRESS10:
        return _decompress_xpress10(buf, verify=verify)

    if identifier == COMPRESSION_SCHEME.COMPRESS_LZ4:
        return _decompress_lz4(buf)

    return buf


def decompress_size(buf: bytes) -> int | None:
    """Return the decompressed size of the given bytes according to the encoded compression scheme.

    Args:
        buf: The compressed bytes to return the decompressed size of.

    Raises:
        ValueError: If the buffer is a SCRUB erase marker.
    """
    identifier = buf[0] >> 3

    if identifier == COMPRESSION_SCHEME.COMPRESS_7BITASCII:
        # Low 3 header bits hold the valid bit count of the final packed byte; the rest are full 8-bit bytes.
        # https://github.com/microsoft/Extensible-Storage-Engine/blob/7030fe7407615160e54d152e4ef704eede2fdd7e/dev/ese/src/ese/compression.cxx#L2131-L2137
        return ((len(buf) - 2) * 8 + (buf[0] & 7) + 1) // 7

    if identifier == COMPRESSION_SCHEME.COMPRESS_7BITUNICODE:
        return 2 * (((len(buf) - 2) * 8 + (buf[0] & 7) + 1) // 7)

    if identifier in (
        COMPRESSION_SCHEME.COMPRESS_XPRESS,
        COMPRESSION_SCHEME.COMPRESS_XPRESS10,
        COMPRESSION_SCHEME.COMPRESS_LZ4,
    ):
        return cast("int", _H.unpack_from(buf, 1)[0])

    if identifier == COMPRESSION_SCHEME.COMPRESS_SCRUB:
        raise ValueError("Record is a SCRUB erase marker: no decompressed size")

    if identifier == COMPRESSION_SCHEME.COMPRESS_XPRESS9:
        return lzxpress9.decompressed_size(buf[_XPRESS9_HEADER_SIZE:])

    return None


def _decompress_xpress(buf: bytes, *, verify: bool = True) -> bytes:
    """Decompress an XPRESS (0x3) cell: 3-byte ESE header + Plain LZ77 stream.

    When ``verify`` is True, checks that the decoded length matches the
    header's declared uncompressed size.

    References:
        - https://github.com/microsoft/Extensible-Storage-Engine/blob/7030fe7407615160e54d152e4ef704eede2fdd7e/dev/ese/src/ese/compression.cxx#L2316-L2327
    """
    declared = _H.unpack_from(buf, 1)[0]
    plaintext = lzxpress.decompress(buf[_XPRESS_HEADER_SIZE:], declared)
    if verify and len(plaintext) != declared:
        raise ValueError(f"XPRESS decoded {len(plaintext)} bytes but header declares {declared}")
    return plaintext


def _decompress_xpress9(buf: bytes, *, verify: bool = True) -> bytes:
    """Decompress an XPRESS9 (0x5) cell: 5-byte ESE header + XPRESS9 blocks.

    When ``verify`` is True, checks the CRC-32C of the plaintext against
    the value stored in the header.

    References:
        - https://github.com/microsoft/Extensible-Storage-Engine/blob/7030fe7407615160e54d152e4ef704eede2fdd7e/dev/ese/src/ese/compression.cxx#L2458-L2465
    """
    stored_crc = _I.unpack_from(buf, 1)[0]
    plaintext = lzxpress9.decompress(buf[_XPRESS9_HEADER_SIZE:])
    if verify and (actual_crc := crc32c.crc32c(plaintext)) != stored_crc:
        raise ValueError(f"XPRESS9 plaintext CRC-32C mismatch: 0x{stored_crc:08x} vs 0x{actual_crc:08x}")
    return plaintext


def _decompress_xpress10(buf: bytes, *, verify: bool = True) -> bytes:
    """Decompress an XPRESS10 (0x6) cell: 15-byte ESE header + LZ4 block.

    When ``verify`` is True, checks the CRC-64/NVME of the compressed payload
    and the CRC-32C of the plaintext.

    References:
        - https://github.com/microsoft/Extensible-Storage-Engine/blob/7030fe7407615160e54d152e4ef704eede2fdd7e/dev/ese/src/ese/compression.cxx#L2581-L2593
        - https://github.com/microsoft/Extensible-Storage-Engine/blob/7030fe7407615160e54d152e4ef704eede2fdd7e/dev/ese/src/ese/compression.cxx#L2615-L2619
    """
    _, size, stored_crc32, stored_crc64 = _XPRESS10_HEADER.unpack_from(buf)
    payload = buf[_XPRESS10_HEADER_SIZE:]

    if verify and (actual_crc64 := crc64c.crc64c(payload)) != stored_crc64:
        raise ValueError(f"XPRESS10 payload CRC-64 mismatch: 0x{stored_crc64:016x} vs 0x{actual_crc64:016x}")

    plaintext = cast("bytes", lz4.decompress(payload, size))

    if verify and (actual_crc32 := crc32c.crc32c(plaintext)) != stored_crc32:
        raise ValueError(f"XPRESS10 plaintext CRC-32C mismatch: 0x{stored_crc32:08x} vs 0x{actual_crc32:08x}")

    return plaintext


def _decompress_lz4(buf: bytes) -> bytes:
    """Decompress an LZ4 (0x7) cell: 3-byte ESE header + LZ4 block.

    LZ4 carries no checksum, so there is nothing to verify.

    References:
        - https://github.com/microsoft/Extensible-Storage-Engine/blob/7030fe7407615160e54d152e4ef704eede2fdd7e/dev/ese/src/ese/compression.cxx#L2643-L2699
    """
    _, size = _LZ4_HEADER.unpack_from(buf)
    return cast("bytes", lz4.decompress(buf[_LZ4_HEADER_SIZE:], size))
