from __future__ import annotations

import codecs
from decimal import Decimal
from io import BytesIO
from typing import TYPE_CHECKING, BinaryIO, TypeAlias
from uuid import UUID

from dissect.cstruct import f32, f64, u16, u32, u64
from dissect.util.ts import oatimestamp, wintimestamp

from dissect.database.pff.c_ltp import c_ltp
from dissect.database.pff.c_ndb import c_ndb
from dissect.database.pff.exception import InvalidDatabase
from dissect.database.pff.ndb import ANSI, parse

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from datetime import datetime

    from dissect.cstruct import Structure

    from dissect.database.pff.ndb import Node

    PropertyValue: TypeAlias = (
        int | float | Decimal | bool | str | bytes | datetime | UUID | None | list["PropertyValue"]
    )


class Heap:
    """Heap-on-Node (HN) implementation.

    A heap divides the data of a node into small allocations, which are identified by a HID.

    Args:
        node: The node to read the heap from.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/77ce49a3-3772-4d8d-bb2c-2f7520a238a6
    """

    def __init__(self, node: Node):
        self.node = node
        self.blocks = node.open().blocks
        # There is a heap for every object, so do not use a cache that has a reference back to the heap
        self._cache: dict[int, tuple[bytes, list[int]]] = {}

        buf, _ = self._block(0)
        header = parse(c_ltp.HNHeader, buf)
        if header.bSig != c_ltp.HN_SIGNATURE:
            raise InvalidDatabase(f"Node 0x{node.nid:x} does not have a heap")

        self.client = header.bClientSig
        self.root = header.hidUserRoot

    def __repr__(self) -> str:
        return f"<Heap node=0x{self.node.nid:x} client={self.client.name} blocks={len(self.blocks)}>"

    def _block(self, index: int) -> tuple[bytes, list[int]]:
        """Return the data of a block of the heap, and the offsets of the allocations in it."""
        if index not in self._cache:
            if index >= len(self.blocks):
                raise InvalidDatabase(f"Heap of node 0x{self.node.nid:x} has no block {index}")

            buf = self.blocks[index].data
            header = parse(c_ltp.HNPageHeader, buf)
            self._cache[index] = buf, parse(c_ltp.HNPageMap, buf[header.ibHnpm :]).rgibAlloc

        return self._cache[index]

    def get(self, hid: int) -> bytes:
        """Return the data of the allocation with the given HID."""
        index_bits = self.node.pff.format.hid_index_bits
        index = (hid >> 5) & ((1 << index_bits) - 1)

        buf, offsets = self._block(hid >> (5 + index_bits))
        if not 0 < index < len(offsets):
            raise InvalidDatabase(f"Heap of node 0x{self.node.nid:x} has no allocation 0x{hid:x}")

        return buf[offsets[index - 1] : offsets[index]]

    def subnode(self, nid: int) -> Node:
        """Return the subnode with the given NID of the node that this heap is in."""
        if (node := self.node.subnodes.get(nid)) is None:
            raise InvalidDatabase(f"Node 0x{self.node.nid:x} has no subnode 0x{nid:x}")
        return node

    def find(self, hnid: int) -> bytes | Node:
        """Return what a HNID refers to, which is either the data of an allocation of this heap or a subnode."""
        if hnid & c_ndb.NID_TYPE_MASK:
            return self.subnode(hnid)
        return self.get(hnid) if hnid else b""


class BTH:
    """BTree-on-Heap (BTH) implementation, iterates over all data records in the BTree.

    Args:
        heap: The heap that contains the BTree.
        hid: The HID of the BTree header.
        record: The structure of a data record, including the key.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/2dd1a95a-c8b1-4ac5-87d1-10cb8de64053
    """

    def __init__(self, heap: Heap, hid: int, record: type[Structure]):
        self.heap = heap
        self.header = parse(c_ltp.BTHHeader, heap.get(hid))
        self.record = record

        if self.header.bType != c_ltp.HNClient.BTH or self.header.cbKey + self.header.cbEnt != len(record):
            raise InvalidDatabase(f"Allocation 0x{hid:x} of node 0x{heap.node.nid:x} is not the expected BTree")

    def __iter__(self) -> Iterator[Structure]:
        hids = [self.header.hidRoot] if self.header.hidRoot else []

        # Index records consist of a key and the HID of the next level
        key_size = self.header.cbKey
        size = key_size + len(c_ltp.HID)
        for _ in range(self.header.bIdxLevels):
            children = {}
            for buf in map(self.heap.get, hids):
                children.update((u32(buf[i + key_size : i + size]), None) for i in range(0, len(buf) - size + 1, size))
            hids = list(children)

        for buf in map(self.heap.get, hids):
            yield from self.record[len(buf) // len(self.record)](buf)


class Properties:
    """A collection of properties, the base for both a :class:`PropertyContext` and a :class:`TableRow`.

    Args:
        heap: The heap that contains the values that are too large to store with the property itself.
        values: The type and value of every property, by property ID.
        inline_size: The largest size for which the value is stored with the property itself, instead of a HNID.
    """

    def __init__(self, heap: Heap, values: dict[int, tuple[c_ltp.PropertyType, bytes]], inline_size: int):
        self.heap = heap
        self._values = values
        self._inline_size = inline_size

    def __contains__(self, id: int) -> bool:
        return id in self._values

    def __iter__(self) -> Iterator[int]:
        yield from self._values

    def type(self, id: int) -> c_ltp.PropertyType:
        """Return the type of a property."""
        return self._values[id][0]

    def open(self, id: int) -> BinaryIO:
        """Open the raw value of a property as a stream. For an object this is the data of the object."""
        value = self._find(id)
        return BytesIO(value) if isinstance(value, bytes) else value.open()

    def raw(self, id: int) -> bytes:
        """Return the raw value of a property."""
        value = self._find(id)
        return value if isinstance(value, bytes) else value.open().read()

    def node(self, id: int) -> Node:
        """Return the node that a property refers to, which has to be an object."""
        if self.type(id) != c_ltp.PropertyType.OBJECT:
            raise InvalidDatabase(f"Property 0x{id:04x} is not an object")
        return self.heap.subnode(parse(c_ltp.PCObject, self.heap.get(self._hnid(id))).Nid)

    def _find(self, id: int) -> bytes | Node:
        """Return the raw value of a property, or the node that has the value as its data."""
        type, value = self._values[id]
        if (fixed := FIXED_TYPES.get(type)) is not None and fixed[0] <= self._inline_size:
            return value[: fixed[0]]
        if type == c_ltp.PropertyType.OBJECT:
            return self.node(id)
        return self.heap.find(self._hnid(id))

    def _hnid(self, id: int) -> int:
        """Return the HNID that is stored for a property, instead of the value itself."""
        _, value = self._values[id]
        try:
            return u32(value)
        except ValueError as e:
            raise InvalidDatabase(f"Property 0x{id:04x} does not have a HNID: {e}") from e

    def get(self, id: int, encoding: str | None = None) -> PropertyValue:
        """Return the value of a property.

        Args:
            id: The ID of the property.
            encoding: The encoding of the value, only needed for 8-bit strings.
        """
        return decode_value(self.type(id), self.raw(id), encoding)


class PropertyContext(Properties):
    """Property Context (PC) implementation, the properties of a folder, message, attachment, etc.

    Args:
        node: The node to read the properties from.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/294c83c6-ff92-42f5-b6b6-876c29fa9737
    """

    def __init__(self, node: Node):
        heap = Heap(node)
        if heap.client != c_ltp.HNClient.PC:
            raise InvalidDatabase(f"Node 0x{node.nid:x} does not have a property context")

        records = BTH(heap, heap.root, c_ltp.PCRecord)
        super().__init__(heap, {r.wPropId: (r.wPropType, r.dwValueHnid) for r in records}, inline_size=4)


class TableContext:
    """Table Context (TC) implementation, a table in which every row has the same columns.

    Args:
        node: The node to read the table from.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5e48be0d-a75a-4918-a277-50408ff96740
    """

    def __init__(self, node: Node):
        self.heap = Heap(node)
        if self.heap.client != c_ltp.HNClient.TC:
            raise InvalidDatabase(f"Node 0x{node.nid:x} does not have a table context")

        self.info = parse(c_ltp.TCInfo, self.heap.get(self.heap.root))

        # Every row ends with a bitmap of the columns
        *_, start, end = self.info.rgib
        if start >= end or any(column.iBit >= (end - start) * 8 for column in self.info.rgTCOLDESC):
            raise InvalidDatabase(f"Table of node 0x{node.nid:x} has invalid columns")

    def __iter__(self) -> Iterator[TableRow]:
        """Iterate over all rows, in the order in which they are stored."""
        if not self.info.hnidRows:
            return

        record = c_ltp.TCRowIDANSI if self.heap.node.pff.format is ANSI else c_ltp.TCRowIDUnicode
        row_ids = {r.dwRowIndex: r.dwRowID for r in BTH(self.heap, self.info.hidRowIndex, record)}

        rows = self.heap.find(self.info.hnidRows)
        buffers = [rows] if isinstance(rows, bytes) else (block.data for block in rows.open().blocks)

        # Rows are never split over two blocks, so there can be unused space at the end of every block
        size = self.info.rgib[3]
        rows = (buf[i : i + size] for buf in buffers for i in range(0, len(buf) - size + 1, size))
        for index, buf in enumerate(rows):
            if index in row_ids:
                yield TableRow(self, row_ids[index], buf)


class TableRow(Properties):
    """A row in a Table Context.

    Args:
        table: The table that the row is in.
        id: The ID of the row, which often is the NID of the item that the row is about.
        buf: The data of the row.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/c48fa6b4-bfd4-49d7-80f8-8718bc4bcddc
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/dc3b980b-9d16-4451-ad1c-7384540f11ec
    """

    def __init__(self, table: TableContext, id: int, buf: bytes):
        self.id = id

        # The Cell Existence Block at the end of the row is a bitmap of the columns that have a value
        exists = buf[table.info.rgib[2] :]
        values = {
            column.wPropId: (column.wPropType, buf[column.ibData : column.ibData + column.cbData])
            for column in table.info.rgTCOLDESC
            if exists[column.iBit // 8] & (0x80 >> column.iBit % 8)
        }
        super().__init__(table.heap, values, inline_size=8)


# The size and decoder of all types that have a fixed size
FIXED_TYPES: dict[c_ltp.PropertyType, tuple[int, Callable[[bytes], PropertyValue]]] = {
    c_ltp.PropertyType.INTEGER16: (2, lambda buf: u16(buf, sign=True)),
    c_ltp.PropertyType.INTEGER32: (4, lambda buf: u32(buf, sign=True)),
    c_ltp.PropertyType.FLOATING32: (4, f32),
    c_ltp.PropertyType.FLOATING64: (8, f64),
    c_ltp.PropertyType.CURRENCY: (8, lambda buf: Decimal(u64(buf, sign=True)) / 10000),
    c_ltp.PropertyType.FLOATING_TIME: (8, lambda buf: oatimestamp(u64(buf))),
    c_ltp.PropertyType.ERROR_CODE: (4, u32),
    c_ltp.PropertyType.BOOLEAN: (1, lambda buf: buf != b"\x00"),
    c_ltp.PropertyType.INTEGER64: (8, lambda buf: u64(buf, sign=True)),
    c_ltp.PropertyType.TIME: (8, lambda buf: wintimestamp(u64(buf))),
    c_ltp.PropertyType.GUID: (16, lambda buf: UUID(bytes_le=buf)),
}


def decode_value(type: c_ltp.PropertyType, buf: bytes, encoding: str | None = None) -> PropertyValue:
    """Decode the raw value of a property.

    This is ``None`` for a value that does not have the size of its type, or a timestamp that is out of range.

    Args:
        type: The type of the property.
        buf: The raw value.
        encoding: The encoding of the value, only needed for 8-bit strings.

    References:
        - https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/0c77892e-288e-435a-9c49-be1c20c7afdb
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/8867b1c4-d15c-49ae-bb78-5e35615c4cfd
    """
    if type & c_ltp.PROPERTY_TYPE_MULTIPLE:
        type = c_ltp.PropertyType(type & ~c_ltp.PROPERTY_TYPE_MULTIPLE)
        return [decode_value(type, value, encoding) for value in _split_values(type, buf)]

    if (fixed := FIXED_TYPES.get(type)) is not None:
        size, decode = fixed
        try:
            return decode(buf) if len(buf) == size else None
        except (ValueError, OverflowError):
            # A timestamp that is out of range
            return None

    if type == c_ltp.PropertyType.STRING:
        return buf.decode("utf-16-le", errors="backslashreplace").rstrip("\x00")

    if type == c_ltp.PropertyType.STRING8:
        if encoding in ("utf-16-le", "utf-16-be"):
            # Not possible for an 8-bit string, but archives made by ExMerge can have this code page for UTF-8
            # https://github.com/libyal/libpff/blob/main/documentation/Personal%20Folder%20File%20(PFF)%20format.asciidoc
            encoding = "utf-8"
        return buf.decode(encoding or "cp1252", errors="backslashreplace").rstrip("\x00")

    return buf


def _split_values(type: c_ltp.PropertyType, buf: bytes) -> list[bytes]:
    """Split the raw value of a property with multiple values."""
    if (fixed := FIXED_TYPES.get(type)) is not None:
        size, _ = fixed
        return [buf[i : i + size] for i in range(0, len(buf), size)]

    if not buf:
        return []

    # Values of a variable size are preceded by their number and offsets
    offsets = parse(c_ltp.PCMultiValue, buf).rgulDataOffsets
    return [buf[start:end] for start, end in zip(offsets, [*offsets[1:], len(buf)], strict=False)]


# Code pages for which Python does not use the name cp<number>
CODE_PAGES = {
    1200: "utf-16-le",
    1201: "utf-16-be",
    10000: "mac-roman",
    # Windows-1252 is used for these in practice, see https://encoding.spec.whatwg.org/#names-and-labels
    20127: "cp1252",
    28591: "cp1252",
    20866: "koi8-r",
    20932: "euc-jp",
    20936: "gb2312",
    21866: "koi8-u",
    28592: "iso8859-2",
    28593: "iso8859-3",
    28594: "iso8859-4",
    28595: "iso8859-5",
    28596: "iso8859-6",
    28597: "iso8859-7",
    28598: "iso8859-8",
    28599: "iso8859-9",
    28603: "iso8859-13",
    28605: "iso8859-15",
    38598: "iso8859-8",
    50220: "iso2022-jp",
    50221: "iso2022-jp",
    50222: "iso2022-jp",
    50225: "iso2022-kr",
    51932: "euc-jp",
    51936: "gb2312",
    51949: "euc-kr",
    52936: "hz",
    54936: "gb18030",
    65000: "utf-7",
    65001: "utf-8",
}


def code_page_encoding(code_page: int | None) -> str:
    """Return the name of the encoding for a Windows code page, ``cp1252`` if it is not known."""
    name = CODE_PAGES.get(code_page, f"cp{code_page}")
    try:
        return codecs.lookup(name).name
    except LookupError:
        return "cp1252"
