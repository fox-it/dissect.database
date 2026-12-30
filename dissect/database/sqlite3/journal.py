from __future__ import annotations

import struct
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

from dissect.database.sqlite3.c_sqlite3 import c_sqlite3
from dissect.database.sqlite3.exception import InvalidDatabase

if TYPE_CHECKING:
    from collections.abc import Iterator

# See https://sqlite.org/fileformat2.html#the_rollback_journal
JOURNAL_HEADER_MAGIC = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"

# The sizes that SQLite supports, which are all powers of two
SECTOR_SIZES = [2**i for i in range(5, 17)]
PAGE_SIZES = [2**i for i in range(9, 17)]


class Journal:
    """Rollback journal implementation.

    A transaction copies the original contents of a page to the journal before it changes that page in the database.
    When the transaction is finished, the journal is deleted, emptied, or its header is cleared. So if there still is a
    header, the transaction was interrupted and the pages in the journal have to replace the ones in the database.

    A transaction on multiple databases is already finished when its super-journal is deleted. That is not checked, so
    if the journal itself was not deleted after that, the changes are rolled back anyway.

    Args:
        fh: The path or file-like object to open a journal on.
        page_size: The page size of the database, for journals that do not have it in their header.

    Raises:
        ~dissect.database.sqlite3.exception.InvalidDatabase: If the file-like object does not look like a journal based
            on its header.

    References:
        - https://sqlite.org/fileformat2.html#the_rollback_journal
        - https://sqlite.org/atomiccommit.html
    """

    _HEADER_STRUCT = c_sqlite3.journal_header
    _HEADER_MAGIC = JOURNAL_HEADER_MAGIC

    def __init__(self, fh: Path | BinaryIO, page_size: int):
        self.path = fh if isinstance(fh, Path) else None
        self.fh = fh.open("rb") if isinstance(fh, Path) else fh

        self.header = self._read_header(0)
        if self.header is not None and self.header.magic != self._HEADER_MAGIC:
            self.close()
            raise InvalidDatabase("Invalid journal header magic")

        # SQLite2 and versions of SQLite3 before 3.5.8 do not store the page size
        self.page_size = getattr(self.header, "page_size", 0) or page_size
        # The number of the page, its contents and a checksum
        self._record_struct = struct.Struct(f">I{self.page_size}sI")

    def close(self) -> None:
        """Close the journal."""
        # Only close the file handle if we opened it using a path
        if self.path is not None:
            self.fh.close()

    @cached_property
    def page_map(self) -> dict[int, int]:
        """The offset in the journal of the original contents of every changed page, by page number."""
        page_map = {}
        record = self._record_struct

        for offset, header in self._segments():
            self.fh.seek(offset)
            for _ in range(header.page_count):
                if len(buf := self.fh.read(record.size)) != record.size:
                    return page_map

                num, data, checksum = record.unpack(buf)
                if checksum != self._checksum(header.nonce, num, data):
                    # The journal is not completely written from here on, so the database still has the original pages
                    return page_map

                # The contents come after the page number
                page_map[num] = offset + 4
                offset += record.size

        return page_map

    def get(self, num: int) -> bytes | None:
        """Return the contents of a page before the transaction, or ``None`` if the transaction did not change it.

        The result is empty if the page did not exist yet, the same as when reading after the end of the database.

        Args:
            num: The page number, starting at 1.
        """
        if self.header is not None and num > self.header.initial_size:
            return b""

        if (offset := self.page_map.get(num)) is None:
            return None

        self.fh.seek(offset)
        return self.fh.read(self.page_size)

    def _read_header(self, offset: int) -> c_sqlite3.journal_header | None:
        """Return the header at the given offset, or ``None`` if it is cleared or not complete."""
        self.fh.seek(offset)
        buf = self.fh.read(len(self._HEADER_STRUCT))
        if len(buf) != len(self._HEADER_STRUCT) or buf[0] == 0:
            # A header is cleared by overwriting it with zeros, and SQLite only looks at the first byte as well
            return None
        return self._HEADER_STRUCT(buf)

    def _segments(self) -> Iterator[tuple[int, c_sqlite3.journal_header]]:
        """Iterate over the offset of the first page and the header of every segment.

        There is more than one if the changes of the transaction did not fit in the cache.
        """
        if (header := self.header) is None:
            return

        # All segments have the same sizes in their header
        sector_size = header.sector_size
        if sector_size not in SECTOR_SIZES or self.page_size not in PAGE_SIZES:
            raise InvalidDatabase("Invalid sector or page size in journal header")

        offset = 0
        while header is not None and header.magic == self._HEADER_MAGIC:
            # The header is padded to the size of a sector
            offset += sector_size
            yield offset, header

            # The next segment starts at the first sector after the pages
            offset += header.page_count * self._record_struct.size
            offset += -offset % sector_size
            header = self._read_header(offset)

    def _checksum(self, nonce: int, num: int, data: bytes) -> int:
        """Calculate the checksum of a page, which only covers every 200th byte, counted from the end."""
        return (nonce + sum(data[-200::-200])) & 0xFFFFFFFF
