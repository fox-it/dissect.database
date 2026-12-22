from __future__ import annotations

from dissect.util.hash.crc32 import crc32


def compute_crc(data: bytes, crc: int = 0) -> int:
    """Compute the PST CRC of the given bytes.

    This is a regular CRC-32, only without the inversion of the initial value and of the result.

    Args:
        data: The data to compute the CRC of.
        crc: The initial value of the CRC.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/39c35207-130f-4d83-96f8-2b311a285a8f
    """
    return crc32(data, crc ^ 0xFFFFFFFF) ^ 0xFFFFFFFF
