from __future__ import annotations

from functools import lru_cache
from itertools import pairwise
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO, NamedTuple

from dissect.database.sqlite2.c_sqlite2 import c_sqlite2, c_sqlite2_endian
from dissect.database.sqlite2.exception import InvalidDatabase, InvalidPageNumber, InvalidSQL
from dissect.database.sqlite2.journal import Journal
from dissect.database.sqlite3.exception import InvalidSQL as SQLite3InvalidSQL
from dissect.database.sqlite3.sqlite3 import Row as SQLite3Row
from dissect.database.sqlite3.sqlite3 import Table as SQLite3Table
from dissect.database.sqlite3.util import find_sidecar

if TYPE_CHECKING:
    from collections.abc import Iterator
    from types import TracebackType

    from typing_extensions import Self

PAGE_SIZE = c_sqlite2.SQLITE_PAGE_SIZE

# At least four cells have to fit in a page, so the rest of a larger one is in a list of other pages
MAX_LOCAL_PAYLOAD = ((PAGE_SIZE - len(c_sqlite2.PageHdr)) // 4 - (len(c_sqlite2.CellHdr) + 4)) & ~3


class SQLite2:
    """SQLite2 database implementation.

    All values in the rows of a table are strings, because that is how this version stores them. The only exception is a
    column that is declared as ``INTEGER PRIMARY KEY``.

    By default the database is read as it is, which can include a part of the changes of an unfinished transaction. Use
    ``journal`` to roll those back, like SQLite does when it opens the database.

    Args:
        fh: The path or file-like object to open an SQLite2 database on.
        journal: The path or file-like object of the journal to roll back an unfinished transaction with, or ``True`` to
            look for one next to the database.

    Raises:
        ~dissect.database.sqlite2.exception.InvalidDatabase: If the file-like object does not look like an SQLite2
            database based on the header magic, or if the journal is invalid.
    """

    def __init__(self, fh: Path | BinaryIO, *, journal: Journal | Path | BinaryIO | bool = False):
        self.path = fh if isinstance(fh, Path) else None
        self.fh = fh.open("rb") if isinstance(fh, Path) else fh
        self.journal = None

        self.fh.seek(0)
        buf = self.fh.read(len(c_sqlite2.PageOne))

        if journal is True:
            journal = find_sidecar(fh, "-journal")

        if journal:
            try:
                self.journal = journal if isinstance(journal, Journal) else Journal(journal)
                # The header is part of the first page, so the transaction can have changed or damaged that too
                if (page := self.journal.get(1)) is not None:
                    buf = page
            except Exception:
                self.close()
                raise

        if not buf.startswith(c_sqlite2.SQLITE2_HEADER_MAGIC) or len(buf) < len(c_sqlite2.PageOne):
            self.close()
            raise InvalidDatabase("Invalid header magic")

        # Databases are in the byte order of the system that created them
        for cs in c_sqlite2_endian.values():
            header = cs.PageOne(buf)
            if header.iMagic == c_sqlite2.MAGIC:
                break
        else:
            self.close()
            raise InvalidDatabase("Invalid byte order magic")

        self._cs = cs
        self.header = header

        self.raw_page = lru_cache(256)(self.raw_page)

    def __repr__(self) -> str:
        return f"<SQLite2 path={self.path} fh={self.fh} journal={self.journal}>"

    def __enter__(self) -> Self:
        return self

    def __exit__(self, _: type[BaseException] | None, __: BaseException | None, ___: TracebackType | None) -> bool:
        self.close()
        return False

    def close(self) -> None:
        """Close the database and journal."""
        # Only close the file handle if we opened it using a path
        if self.path is not None:
            self.fh.close()

        if self.journal is not None:
            self.journal.close()

    def table(self, name: str) -> Table | None:
        """Return the table with the given name, or ``None`` if it does not exist."""
        name = name.lower()
        return next((table for table in self.tables() if table.name.lower() == name), None)

    def tables(self) -> Iterator[Table]:
        """Iterate over all tables."""
        # Page 2 is the root of the sqlite_master table
        for cell in self._cells(2):
            try:
                type_, name, table_name, page, sql = cell.values
                page = int(page)
            except (TypeError, ValueError) as e:
                raise InvalidDatabase("Invalid row in the list of tables") from e

            if type_ == "table":
                if name is None or sql is None:
                    raise InvalidDatabase("Table without a name or definition in the list of tables")

                yield Table(self, type_, name, table_name, page, sql)

    def raw_page(self, num: int) -> bytes:
        """Return the contents of a page, which come from the journal if an unfinished transaction changed the page.

        Args:
            num: The page number, starting at 1.
        """
        if num >= 1:
            if self.journal is None or (buf := self.journal.get(num)) is None:
                self.fh.seek((num - 1) * PAGE_SIZE)
                buf = self.fh.read(PAGE_SIZE)

            if len(buf) == PAGE_SIZE:
                return buf

        raise InvalidPageNumber("Page number exceeds boundaries")

    def _cells(self, num: int, pages: set[int] | None = None) -> Iterator[Cell]:
        """Iterate over all cells in a tree, ordered by key.

        Args:
            num: The number of the page with the root of the tree.
            pages: The numbers of the pages in the tree that are already read, to detect loops.
        """
        pages = set() if pages is None else pages
        if num in pages:
            raise InvalidDatabase(f"Page {num} is in the same tree more than once")
        pages.add(num)

        buf = self.raw_page(num)
        header = self._cs.PageHdr(buf)

        offset = header.firstCell
        offsets = set()
        while offset:
            if offset in offsets:
                raise InvalidDatabase(f"Loop in the cells of page {num}")
            offsets.add(offset)

            if offset > PAGE_SIZE - len(self._cs.CellHdr):
                raise InvalidDatabase(f"Cell at offset {offset} exceeds page {num}")

            cell = self._cs.CellHdr(buf[offset:])
            if cell.leftChild:
                yield from self._cells(cell.leftChild, pages)

            key_size = cell.nKey | cell.nKeyHi << 16
            size = key_size + (cell.nData | cell.nDataHi << 16)
            payload = self._read_payload(buf[offset + len(cell) :], size)
            yield Cell(payload[:key_size], payload[key_size:])

            offset = cell.iNext

        if header.rightChild:
            yield from self._cells(header.rightChild, pages)

    def _read_payload(self, buf: bytes, size: int) -> bytes:
        """Return the key and data of a cell, including the part that is in other pages.

        Args:
            buf: The contents of the page after the header of the cell.
            size: The size of the key and data together.
        """
        if len(buf) < (size if size <= MAX_LOCAL_PAYLOAD else MAX_LOCAL_PAYLOAD + len(self._cs.Pgno)):
            raise InvalidDatabase("Local part of a cell exceeds the page")

        if size <= MAX_LOCAL_PAYLOAD:
            return buf[:size]

        # The number of the first overflow page comes after the local part. Every overflow page starts with the number
        # of the next one, followed by 1020 bytes of the payload.
        result = [buf[:MAX_LOCAL_PAYLOAD]]
        num = self._cs.Pgno(buf[MAX_LOCAL_PAYLOAD:])
        for _ in range(MAX_LOCAL_PAYLOAD, size, PAGE_SIZE - 4):
            page = self.raw_page(num)
            num = self._cs.Pgno(page)
            result.append(page[4:])

        return b"".join(result)[:size]


class Cell(NamedTuple):
    """An entry of a table.

    Args:
        raw_key: The number of the row, encoded in such a way that sorting the bytes also sorts the numbers.
        data: The offsets and values of all columns.
    """

    raw_key: bytes
    data: bytes

    @property
    def key(self) -> int:
        """The number of the row."""
        # The highest bit is inverted, so that negative numbers come first
        return int.from_bytes(self.raw_key, "big") - 0x80000000

    @property
    def values(self) -> list[str | None]:
        """The values of all columns."""
        # The data starts with the offsets of all values, and the first value comes directly after those
        size = len(self.data)
        width = 1 if size < 256 else 2 if size < 65536 else 3
        header_size = int.from_bytes(self.data[:width], "little")
        offsets = [int.from_bytes(self.data[i : i + width], "little") for i in range(0, header_size, width)]

        if offsets != sorted(offsets) or (offsets and offsets[-1] > size):
            raise InvalidDatabase("Invalid offsets of the values in a cell")

        # Strings are null-terminated, so a value without any data is not an empty string
        return [
            self.data[start : end - 1].decode(errors="surrogateescape") if start != end else None
            for start, end in pairwise(offsets)
        ]


class Row(SQLite3Row):
    """A row in an SQLite2 database."""


class Table(SQLite3Table):
    """A table in an SQLite2 database."""

    sqlite: SQLite2

    def __init__(self, sqlite: SQLite2, type_: str, name: str, table_name: str, page: int, sql: str):
        try:
            super().__init__(sqlite, type_, name, table_name, page, sql)
        except SQLite3InvalidSQL as e:
            raise InvalidSQL(str(e)) from e

    def rows(self) -> Iterator[Row]:
        """Iterate over the rows in this table."""
        for cell in self.sqlite._cells(self.page):
            yield Row(self, cell)
