from __future__ import annotations

from typing import TYPE_CHECKING, BinaryIO

from dissect.database.sqlite2.c_sqlite2 import c_sqlite2, c_sqlite2_endian
from dissect.database.sqlite2.exception import InvalidDatabase
from dissect.database.sqlite3.exception import InvalidDatabase as SQLite3InvalidDatabase
from dissect.database.sqlite3.journal import Journal as SQLite3Journal

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


class Journal(SQLite3Journal):
    """Rollback journal of an SQLite2 database.

    Only the format of version 2.8.0 and later is supported.

    Args:
        fh: The path or file-like object to open a journal on.

    Raises:
        ~dissect.database.sqlite2.exception.InvalidDatabase: If the file-like object does not look like a journal based
            on its header.

    References:
        - https://github.com/sqlite/sqlite/blob/a34b0794e03780b6b8d947097e53721cd510d270/src/pager.c
    """

    # The numbers in a journal are big-endian on all systems, unlike those in the database
    _HEADER_STRUCT = c_sqlite2_endian[">"].JournalHdr
    _HEADER_MAGIC = c_sqlite2.JOURNAL_HEADER_MAGIC

    def __init__(self, fh: Path | BinaryIO):
        try:
            super().__init__(fh, c_sqlite2.SQLITE_PAGE_SIZE)
        except SQLite3InvalidDatabase as e:
            raise InvalidDatabase(str(e)) from e

    def _segments(self) -> Iterator[tuple[int, c_sqlite2.JournalHdr]]:
        """Yield the offset of the first page and the header, because this version only has one segment."""
        if self.header is not None:
            yield len(self.header), self.header

    def _checksum(self, nonce: int, num: int, data: bytes) -> int:
        """Calculate the checksum of a page, which does not cover the contents in this version."""
        return (nonce + num) & 0xFFFFFFFF
