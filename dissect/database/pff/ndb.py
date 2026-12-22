from __future__ import annotations

import logging
import zlib
from bisect import bisect_right
from collections import defaultdict
from functools import cached_property
from itertools import accumulate, chain
from typing import TYPE_CHECKING, BinaryIO, NamedTuple, TypeVar

from dissect.cstruct import u16
from dissect.util.stream import AlignedStream

from dissect.database.pff.c_ndb import c_ndb
from dissect.database.pff.encoding import crypt_cyclic, crypt_permute_decode
from dissect.database.pff.exception import InvalidDatabase, MissingBlock
from dissect.database.pff.util.crc import compute_crc

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.cstruct import Structure

    from dissect.database.pff.pff import PFF

log = logging.getLogger(__name__)

T = TypeVar("T", bound="Structure")


class Format(NamedTuple):
    """The sizes and structures that differ between the variants of the file format."""

    header: type[c_ndb.HeaderANSI | c_ndb.HeaderUnicode]
    data_offset: int
    """The offset in the file from where there can be pages and blocks."""

    page_size: int
    page_trailer: type[c_ndb.PageTrailerANSI | c_ndb.PageTrailerUnicode | c_ndb.PageTrailerUnicode4K]
    bt_page: type[c_ndb.BTPageANSI | c_ndb.BTPageUnicode | c_ndb.BTPageUnicode4K]
    bt_entry: type[c_ndb.BTEntryANSI | c_ndb.BTEntryUnicode]
    nbt_entry: type[c_ndb.NBTEntryANSI | c_ndb.NBTEntryUnicode]
    bbt_entry: type[c_ndb.BBTEntryANSI | c_ndb.BBTEntryUnicode | c_ndb.BBTEntryUnicode4K]

    block_align: int
    block_size: int
    """The largest size of a block in the file, including its trailer."""
    block_trailer: type[c_ndb.BlockTrailerANSI | c_ndb.BlockTrailerUnicode | c_ndb.BlockTrailerUnicode4K]
    x_block: type[c_ndb.XBlockANSI | c_ndb.XBlockUnicode]
    s_block: type[c_ndb.SBlockANSI | c_ndb.SBlockUnicode]
    si_entry: type[c_ndb.SIEntryANSI | c_ndb.SIEntryUnicode]
    sl_entry: type[c_ndb.SLEntryANSI | c_ndb.SLEntryUnicode]

    hid_index_bits: int
    """The size of the index in a HID, see :class:`dissect.database.pff.ltp.Heap`."""


ANSI = Format(
    header=c_ndb.HeaderANSI,
    data_offset=c_ndb.FIRST_AMAP_OFFSET,
    page_size=c_ndb.PAGE_SIZE,
    page_trailer=c_ndb.PageTrailerANSI,
    bt_page=c_ndb.BTPageANSI,
    bt_entry=c_ndb.BTEntryANSI,
    nbt_entry=c_ndb.NBTEntryANSI,
    bbt_entry=c_ndb.BBTEntryANSI,
    block_align=c_ndb.BLOCK_ALIGN,
    block_size=c_ndb.MAX_BLOCK_SIZE,
    block_trailer=c_ndb.BlockTrailerANSI,
    x_block=c_ndb.XBlockANSI,
    s_block=c_ndb.SBlockANSI,
    si_entry=c_ndb.SIEntryANSI,
    sl_entry=c_ndb.SLEntryANSI,
    hid_index_bits=11,
)

UNICODE = Format(
    header=c_ndb.HeaderUnicode,
    data_offset=c_ndb.FIRST_AMAP_OFFSET,
    page_size=c_ndb.PAGE_SIZE,
    page_trailer=c_ndb.PageTrailerUnicode,
    bt_page=c_ndb.BTPageUnicode,
    bt_entry=c_ndb.BTEntryUnicode,
    nbt_entry=c_ndb.NBTEntryUnicode,
    bbt_entry=c_ndb.BBTEntryUnicode,
    block_align=c_ndb.BLOCK_ALIGN,
    block_size=c_ndb.MAX_BLOCK_SIZE,
    block_trailer=c_ndb.BlockTrailerUnicode,
    x_block=c_ndb.XBlockUnicode,
    s_block=c_ndb.SBlockUnicode,
    si_entry=c_ndb.SIEntryUnicode,
    sl_entry=c_ndb.SLEntryUnicode,
    hid_index_bits=11,
)

UNICODE_4K = UNICODE._replace(
    data_offset=c_ndb.FIRST_AMAP_4K_OFFSET,
    page_size=c_ndb.PAGE_SIZE_4K,
    page_trailer=c_ndb.PageTrailerUnicode4K,
    bt_page=c_ndb.BTPageUnicode4K,
    bbt_entry=c_ndb.BBTEntryUnicode4K,
    block_align=c_ndb.BLOCK_ALIGN_4K,
    block_size=c_ndb.MAX_BLOCK_SIZE_4K,
    block_trailer=c_ndb.BlockTrailerUnicode4K,
    hid_index_bits=14,
)

FORMATS: dict[c_ndb.Version, Format] = {
    c_ndb.Version.ANSI_32: ANSI,
    c_ndb.Version.ANSI_32_2: ANSI,
    c_ndb.Version.UNICODE_64: UNICODE,
    c_ndb.Version.UNICODE_64_2: UNICODE,
    c_ndb.Version.UNICODE_64_4K: UNICODE_4K,
}


def parse(structure: type[T], data: bytes | BinaryIO) -> T:
    """Parse a structure. If the archive is damaged, there can be less data than the size of the structure."""
    try:
        return structure(data)
    except EOFError as e:
        raise InvalidDatabase(f"Not enough data for {structure.__name__}: {e}") from e


def compute_signature(offset: int, bid: int) -> int:
    """Compute the signature in the trailer of a page or block from its offset and BID.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/e700a913-9db5-46a4-ac76-37cabea823e1
    """
    value = offset ^ bid
    return (value >> 16 ^ value) & 0xFFFF


class Page:
    """Abstract Page implementation.

    Pages have a fixed size and store their metadata in a page trailer at the end of the page.

    Args:
        pff: The archive that the page is in.
        offset: The offset of the page in the file.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5774b4f2-cdc4-453e-996a-8c8230116930
    """

    def __init__(self, pff: PFF, offset: int):
        self.pff = pff
        self.offset = offset

        buf = pff.read(offset, pff.format.page_size)
        trailer_size = len(pff.format.page_trailer)
        self.data = buf[:-trailer_size]
        self.trailer = pff.format.page_trailer(buf[-trailer_size:])
        self.type = self.trailer.ptype
        self.bid = self.trailer.bid

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} type={self.type.name!r} offset=0x{self.offset:x} bid=0x{self.bid:x}>"

    def is_valid(self) -> bool:
        """Return whether the signature and CRC in the trailer are correct for this page."""
        return (
            compute_signature(self.offset, self.bid) == self.trailer.wSig
            and compute_crc(self.data) == self.trailer.dwCRC
        )


class BTPage(Page):
    """BTree Page implementation, used for the Node BTree (NBT) as well as the Block BTree (BBT).

    Args:
        pff: The archive that the page is in.
        offset: The offset of the page in the file.
        recovered: Whether the page is not a part of the BTree anymore.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/4f0cd8e7-c2d0-4975-90a4-d417cfca77f8
    """

    def __init__(self, pff: PFF, offset: int, *, recovered: bool = False):
        super().__init__(pff, offset)
        self.recovered = recovered

        if self.type not in (c_ndb.PageType.NBT, c_ndb.PageType.BBT) or self.trailer.ptypeRepeat != self.type:
            raise InvalidDatabase(f"Page at offset 0x{offset:x} is not a BTree page")

        self.btpage = pff.format.bt_page(self.data)
        self.level = self.btpage.cLevel

        if self.level > 0:
            self._entry, self._structure = BTEntry, pff.format.bt_entry
        elif self.type == c_ndb.PageType.NBT:
            self._entry, self._structure = NBTEntry, pff.format.nbt_entry
        else:
            self._entry, self._structure = BBTEntry, pff.format.bbt_entry

        # The entries might not be tightly packed, so always use the size that is in the page
        size = self.btpage.cbEnt
        self._offsets = range(0, self.btpage.cEnt * size, size or 1)
        if size < len(self._structure) or self._offsets.stop > len(self.btpage.rgentries):
            raise InvalidDatabase(f"BTree page at offset 0x{offset:x} has invalid entries")

    @cached_property
    def entries(self) -> list[BTEntry] | list[NBTEntry] | list[BBTEntry]:
        """The entries in this page, which are intermediate entries unless this is a leaf page (level 0)."""
        size = len(self._structure)
        return [self._entry(self, self._structure(self.data[i : i + size])) for i in self._offsets]

    @cached_property
    def keys(self) -> list[int]:
        """The keys of the entries in this page, which are in ascending order."""
        return [entry.key for entry in self.entries]

    def __iter__(self) -> Iterator[NBTEntry | BBTEntry]:
        """Iterate over the leaf entries of this page and of all pages below it."""
        for page in self.pages():
            if page.level == 0:
                yield from page.entries

    def pages(self, _seen: set[int] | None = None) -> Iterator[BTPage]:
        """Iterate over this page and all pages below it. Damaged pages are skipped."""
        seen = _seen if _seen is not None else set()
        seen.add(self.offset)
        yield self

        if self.level == 0:
            return

        for entry in self.entries:
            if entry.offset in seen:
                log.warning("Skipping BTree page at offset 0x%x, more than one page refers to it", entry.offset)
                continue

            try:
                page = entry.page
            except InvalidDatabase as e:
                log.warning("Skipping damaged BTree page at offset 0x%x: %s", entry.offset, e)
                continue

            yield from page.pages(seen)

    def find(self, key: int) -> NBTEntry | BBTEntry | None:
        """Find a leaf entry in this page and the pages below it.

        Args:
            key: The key of the entry, which is a NID for the NBT and a BID for the BBT.
        """
        page = self
        try:
            # The key of an intermediate entry is the lowest key in the page that it refers to
            while (i := bisect_right(page.keys, key)) > 0:
                entry = page.entries[i - 1]
                if page.level == 0:
                    if entry.key == key:
                        return entry
                    break
                page = entry.page
        except InvalidDatabase as e:
            log.debug("Unable to find entry 0x%x: %s", key, e)
        return self._damaged_entries.get(key)

    @cached_property
    def _damaged_entries(self) -> dict[int, NBTEntry | BBTEntry]:
        """All leaf entries by their key if one of the pages is damaged, because the keys in that page can be wrong."""
        if all(page.is_valid() for page in self.pages()):
            return {}
        return {entry.key: entry for entry in self}


class BTEntry:
    """BTree Entry (intermediate entry) implementation.

    BTENTRY records contain a key value (NID or BID) and a reference to a child BTPAGE page in the BTree.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/bc8052a3-f300-4022-be31-f0f408fffca0
    """

    def __init__(self, parent_page: BTPage, entry: c_ndb.BTEntryANSI | c_ndb.BTEntryUnicode):
        self.parent_page = parent_page
        self.key = entry.btkey
        self.offset = entry.BREF.ib

    def __repr__(self) -> str:
        return f"<BTEntry key=0x{self.key:x} offset=0x{self.offset:x}>"

    @property
    def page(self) -> BTPage:
        """The page this entry points to."""
        page = self.parent_page.pff.get_page(self.offset)
        if page.type != self.parent_page.type or page.level != self.parent_page.level - 1:
            raise InvalidDatabase(f"BTree page at offset 0x{self.offset:x} has an unexpected type or level")
        return page


class BBTEntry:
    """Block BTree Entry (leaf BBT entry) implementation.

    BBTENTRY records contain information about blocks and are found in BTPAGES with cLevel equal to 0, with the ptype
    of "ptypeBBT". These are the leaf entries of the BBT.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/53a4b926-8ac4-45c9-9c6d-8358d951dbcd
    """

    def __init__(
        self, parent_page: BTPage, entry: c_ndb.BBTEntryANSI | c_ndb.BBTEntryUnicode | c_ndb.BBTEntryUnicode4K
    ):
        self.parent_page = parent_page
        self.key = self.bid = entry.BREF.bid & ~c_ndb.BID_RESERVED
        self.offset = entry.BREF.ib
        self.size = entry.cb
        # Only the 4K format has compressed blocks
        self.size_inflated = getattr(entry, "cbInflated", entry.cb)

    def __repr__(self) -> str:
        return f"<BBTEntry bid=0x{self.bid:x} offset=0x{self.offset:x} size={self.size}>"

    @property
    def block(self) -> Block:
        """The block this entry points to."""
        return Block(self.parent_page.pff, self.bid, self.offset, self.size, self.size_inflated)


class Block:
    """NDB Block implementation.

    Blocks are the fundamental units of data storage at the NDB layer. Blocks are assigned in sizes that are multiples
    of 64 bytes and are aligned on 64-byte boundaries. The maximum size of any block is 8 kilobytes (8192 bytes). In the
    4K format this is 512 bytes and 64 kilobytes, and the data can be compressed.

    Similar to pages, each block stores its metadata in a block trailer placed at the very end of the block so that the
    end of the trailer is aligned with the end of the block.

    Blocks generally fall into one of two categories: data blocks and internal blocks. Data blocks are used to store raw
    data, where internal blocks refer to other blocks. They either form a data tree or a subnode BTree.

    Args:
        pff: The archive that the block is in.
        bid: The BID of the block.
        offset: The offset of the block in the file.
        size: The size of the data in the file.
        size_inflated: The size of the data after decompression, equal to ``size`` if the data is not compressed.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/a9c1981d-d1ea-457c-b39e-dc7fb0eb95d4
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/8f34ce81-7a04-4a31-ba48-e05543daa77f
    """

    def __init__(self, pff: PFF, bid: int, offset: int, size: int, size_inflated: int):
        self.pff = pff
        self.bid = bid
        self.offset = offset
        self.size = size
        self.size_inflated = size_inflated

    def __repr__(self) -> str:
        return f"<Block bid=0x{self.bid:x} offset=0x{self.offset:x} size={self.size}>"

    @property
    def is_internal(self) -> bool:
        """Return whether this block refers to other blocks, instead of having data."""
        return bool(self.bid & c_ndb.BID_INTERNAL)

    @property
    def trailer(self) -> c_ndb.BlockTrailerANSI | c_ndb.BlockTrailerUnicode | c_ndb.BlockTrailerUnicode4K:
        """The block trailer."""
        structure = self.pff.format.block_trailer
        end = self.offset + allocated_size(self.size, self.pff.format)
        return structure(self.pff.read(end - len(structure), len(structure)))

    @property
    def raw(self) -> bytes:
        """The data as it is stored in the file."""
        return self.pff.read(self.offset, self.size)

    @property
    def data(self) -> bytes:
        """The decompressed and decoded data.

        References:
            - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/27ffd5b2-bfac-466b-bc3f-96534c895758
        """
        buf = self.raw

        if self.size != self.size_inflated:
            try:
                buf = zlib.decompress(buf)
            except zlib.error as e:
                raise InvalidDatabase(f"Block 0x{self.bid:x} can not be decompressed: {e}") from e

        if self.is_internal or self.pff.encoding == c_ndb.CryptMethod.NONE:
            return buf

        if self.pff.encoding == c_ndb.CryptMethod.PERMUTE:
            return crypt_permute_decode(buf)

        if self.pff.encoding == c_ndb.CryptMethod.CYCLIC:
            return crypt_cyclic(buf, self.bid & 0xFFFFFFFF)

        raise InvalidDatabase(f"Unsupported encoding method for block data: {self.pff.encoding!r}")

    def is_valid(self) -> bool:
        """Return whether the size, BID, signature and CRC in the trailer are correct for this block."""
        trailer = self.trailer
        return (
            trailer.cb == self.size
            and trailer.bid & ~c_ndb.BID_RESERVED == self.bid
            and trailer.wSig == compute_signature(self.offset, trailer.bid)
            and trailer.dwCRC == compute_crc(self.raw)
        )


def allocated_size(size: int, format: Format) -> int:
    """Return the size of a block in the file, including padding and trailer, from the size of its data."""
    return -(-(size + len(format.block_trailer)) // format.block_align) * format.block_align


class DataTree(AlignedStream):
    """Data Tree implementation, a stream of the data of a node.

    A data tree collectively refers to all the elements that are used to store data. In the simplest case,
    a data tree consists of a single data block, which can hold up to 8,176 bytes. If the data is more than
    8176 bytes, a construct using ``XBLOCK``s and ``XXBLOCK``s is used to store the data in a series of
    data blocks arranged in a tree format.

    Args:
        pff: The archive that the data is in.
        bid: The BID of the data block, ``XBLOCK`` or ``XXBLOCK``. The stream is empty if this is 0.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/45688317-46fb-4038-9ed3-b845d80bdabb
    """

    def __init__(self, pff: PFF, bid: int):
        self.pff = pff
        self.blocks: list[Block] = list(self._blocks(bid)) if bid else []

        sizes = [block.size_inflated for block in self.blocks]
        self._offsets = list(accumulate(sizes, initial=0))
        super().__init__(size=self._offsets[-1], align=max(sizes, default=0) or 1)

    def _blocks(self, bid: int, level: int | None = None) -> Iterator[Block]:
        """Yield all data blocks below a block, which has to be of the given level."""
        block = _get_block(self.pff, bid)
        if not block.is_internal and not level:
            yield block
            return

        x_block = parse(self.pff.format.x_block, block.data)
        if x_block.btype != c_ndb.BlockType.DATA_TREE or x_block.cLevel not in ((level,) if level else (1, 2)):
            raise InvalidDatabase(f"Block 0x{bid:x} is not a data tree block of the expected level")

        for child in x_block.rgbid:
            yield from self._blocks(child, x_block.cLevel - 1)

    def _read(self, offset: int, length: int) -> bytes:
        result = []

        i = bisect_right(self._offsets, offset) - 1
        while length > 0 and i < len(self.blocks):
            start = offset - self._offsets[i]
            buf = self.blocks[i].data[start : start + length]
            result.append(buf)

            offset += len(buf)
            length -= len(buf)
            i += 1

        return b"".join(result)


class Node:
    """NDB Node implementation, a node has data and can have other nodes inside of it (subnodes).

    Args:
        pff: The archive that the node is in.
        nid: The NID of the node.
        bid_data: The BID of the data of the node.
        bid_sub: The BID of the subnode BTree of the node, 0 if it has no subnodes.
        recovered: Whether this is an older state of the node, or a node that does not exist anymore.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/a595a372-090c-42e1-913c-fad7873b202c
    """

    def __init__(self, pff: PFF, nid: int, bid_data: int, bid_sub: int, *, recovered: bool = False):
        self.pff = pff
        self.nid = nid
        self.bid_data = bid_data & ~c_ndb.BID_RESERVED
        self.bid_sub = bid_sub & ~c_ndb.BID_RESERVED
        self.recovered = recovered

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} nid=0x{self.nid:x} type={self.type.name!r} "
            f"data=0x{self.bid_data:x} sub=0x{self.bid_sub:x}>"
        )

    @property
    def type(self) -> c_ndb.NIDType:
        """The type of the node."""
        return c_ndb.NIDType(self.nid & c_ndb.NID_TYPE_MASK)

    def open(self) -> DataTree:
        """Open the data of the node as a stream."""
        return DataTree(self.pff, self.bid_data)

    @cached_property
    def subnodes(self) -> dict[int, Node]:
        """The nodes inside of this node, by NID.

        References:
            - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/0c7d9bd5-e3cf-43cc-9292-a32c7b2666da
        """
        return {node.nid: node for node in self._subnodes(self.bid_sub)} if self.bid_sub else {}

    def is_complete(self) -> bool:
        """Return whether all data of the node still exists, including that of its subnodes."""
        nodes: list[Node] = [self]
        # In a damaged archive, the subnodes can refer to each other
        seen = set()
        while nodes:
            node = nodes.pop()
            if (state := (node.bid_data, node.bid_sub)) in seen:
                continue
            seen.add(state)

            try:
                if not _has_data(node):
                    return False
                nodes.extend(node.subnodes.values())
            except InvalidDatabase:
                return False
        return True

    def _subnodes(self, bid: int, level: int | None = None) -> Iterator[Node]:
        """Yield all subnodes below a block, which has to be of the given level."""
        s_block, entries = _parse_subnode_block(self.pff.format, _get_block(self.pff, bid).data)
        levels = (0, 1) if level is None else (level,)
        if s_block.btype != c_ndb.BlockType.SUBNODE_TREE or s_block.cLevel not in levels:
            raise InvalidDatabase(f"Block 0x{bid:x} is not a subnode block of the expected level")

        for entry in entries:
            if s_block.cLevel > 0:
                yield from self._subnodes(entry.bid, s_block.cLevel - 1)
            else:
                yield Node(self.pff, entry.nid, entry.bidData, entry.bidSub, recovered=self.recovered)


class NBTEntry(Node):
    """Node BTree Entry (leaf NBT entry) implementation.

    NBTENTRY records contain information about nodes and are found in BTPAGES with cLevel equal to 0, with the ptype
    of ptypeNBT. These are the leaf entries of the NBT.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/28fb2116-0998-4485-9844-9711b95603ba
    """

    def __init__(self, parent_page: BTPage, entry: c_ndb.NBTEntryANSI | c_ndb.NBTEntryUnicode):
        super().__init__(parent_page.pff, entry.nid, entry.bidData, entry.bidSub, recovered=parent_page.recovered)
        self.parent_page = parent_page
        self.key = self.nid
        self.nid_parent = entry.nidParent

    @property
    def state(self) -> tuple[int, int, int]:
        """The part of the entry that is different for every state of the node."""
        return self.bid_data, self.bid_sub, self.nid_parent


def _has_data(node: Node) -> bool:
    """Return whether all data blocks of a node still exist, not including those of its subnodes."""
    try:
        node.open()
    except InvalidDatabase:
        return False
    return True


def _get_block(pff: PFF, bid: int) -> Block:
    """Return the block with the given BID, or raise an exception if it does not exist (anymore)."""
    if (block := pff.get_block(bid)) is None:
        raise MissingBlock(f"Block 0x{bid:x} does not exist")
    return block


def _parse_subnode_block(
    format: Format, buf: bytes
) -> tuple[
    c_ndb.SBlockANSI | c_ndb.SBlockUnicode,
    list[c_ndb.SLEntryANSI | c_ndb.SLEntryUnicode | c_ndb.SIEntryANSI | c_ndb.SIEntryUnicode],
]:
    """Return the header and entries of a ``SLBLOCK`` or ``SIBLOCK``."""
    s_block = parse(format.s_block, buf)
    entry = format.si_entry if s_block.cLevel > 0 else format.sl_entry
    return s_block, parse(entry[s_block.cEnt], buf[len(format.s_block) :])


class Recovery:
    """Finds the pages and blocks that are not in use anymore, and with that the nodes that were changed or deleted.

    Nothing in the file is changed in place, except for the header and the allocation maps. Every change is written as
    new pages and blocks, and the space of the old ones is freed. As long as that space is not used for something else,
    the old pages and blocks are still intact. They can be recognized by their trailer, which also has a CRC.

    An old page of the Node BTree contains the nodes at that point in time. A BID is never used for a second time, so if
    there still is a block with the BID that such a node refers to, that is the data that the node had.

    Args:
        pff: The archive to search.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/a6b9c705-4036-421b-8493-2fb2bbb9f3a1
    """

    CHUNK_SIZE = 1024 * 1024

    def __init__(self, pff: PFF):
        self.pff = pff
        self.blocks: dict[int, Block] = {}
        """All blocks that are not in use anymore, by BID. If the BBT is damaged, it can also have blocks that are."""
        self._entries: list[NBTEntry] = []

        for offset, size in self._unused():
            buf = pff.read(offset, size)
            if buf == bytes(size):
                # This space has never been used
                continue

            self._entries.extend(self._find_entries(offset, buf))
            self.blocks.update((block.bid, block) for block in self._find_blocks(offset, buf))

    @cached_property
    def nodes(self) -> dict[int, list[NBTEntry]]:
        """All states of nodes that are not the current one, by NID and from new to old.

        States of which the data is gone are left out, although the subnodes of the others can still be incomplete.
        """
        states = defaultdict(dict)
        for entry in sorted(self._entries, key=lambda entry: entry.parent_page.bid, reverse=True):
            states[entry.nid].setdefault(entry.state, entry)

        nodes = {}
        for nid, entries in states.items():
            if (current := self.pff.get_node(nid)) is not None:
                entries.pop(current.state, None)

            if available := [entry for entry in entries.values() if entry.bid_data and _has_data(entry)]:
                nodes[nid] = available

        return nodes

    @cached_property
    def loose(self) -> list[Node]:
        """The data that no node refers to, not even one that is not in use anymore."""
        # The data of current nodes is also found if the BBT is damaged
        ignore = {entry.bid_data for entry in chain(self._entries, self.pff.nbt_root)}

        for block in self.blocks.values():
            if block.is_internal:
                try:
                    ignore.update(self._references(block))
                except InvalidDatabase as e:
                    log.debug("Skipping internal block 0x%x: %s", block.bid, e)

        return [Node(self.pff, 0, bid, 0, recovered=True) for bid in self.blocks if bid not in ignore]

    def _references(self, block: Block) -> Iterator[int]:
        """Yield the BIDs of everything that an internal block shows to be a part of something else."""
        buf = block.data
        if buf[0] == c_ndb.BlockType.DATA_TREE:
            yield from (bid & ~c_ndb.BID_RESERVED for bid in parse(self.pff.format.x_block, buf).rgbid)
            return

        # This is not data by itself, but it does refer to the data of subnodes
        yield block.bid
        s_block, entries = _parse_subnode_block(self.pff.format, buf)
        if s_block.cLevel == 0:
            yield from (entry.bidData & ~c_ndb.BID_RESERVED for entry in entries)

    def _unused(self) -> Iterator[tuple[int, int]]:
        """Yield the offset and size of everything in the file that is not in use, in chunks."""
        pff = self.pff

        used = [(pff.end_of_file, 0)]
        for page in chain(pff.nbt_root.pages(), pff.bbt_root.pages()):
            # The space of a damaged page can already be used for something else, and its entries can be wrong
            if not page.is_valid():
                continue
            used.append((page.offset, pff.format.page_size))
            if page.level == 0 and page.type == c_ndb.PageType.BBT:
                used.extend((entry.offset, allocated_size(entry.size, pff.format)) for entry in page.entries)

        offset = pff.format.data_offset
        for start, size in sorted(used):
            # The offset of a damaged entry can be anywhere
            start = min(start, pff.end_of_file)
            while offset < start:
                # Let chunks end at a multiple of their size, so that they never end halfway a page
                end = min(start, (offset // self.CHUNK_SIZE + 1) * self.CHUNK_SIZE)
                yield offset, end - offset
                offset = end
            offset = max(offset, start + size)

    def _find_entries(self, offset: int, buf: bytes) -> Iterator[NBTEntry]:
        """Yield all leaf entries of the Node BTree in a buffer that starts at the given offset in the file."""
        size = self.pff.format.page_size
        type_offset = size - len(self.pff.format.page_trailer)

        # The type is in the trailer twice
        page_type = bytes([c_ndb.PageType.NBT] * 2)
        for i in range(-offset % size, len(buf) - size + 1, size):
            if buf.startswith(page_type, i + type_offset):
                try:
                    page = BTPage(self.pff, offset + i, recovered=True)
                    if page.level == 0 and page.is_valid():
                        yield from page.entries
                except InvalidDatabase:
                    # This is something else than a page
                    continue

    def _find_blocks(self, offset: int, buf: bytes) -> Iterator[Block]:
        """Yield all blocks that end in a buffer that starts at the given offset in the file, from back to front."""
        format = self.pff.format
        trailer_size = len(format.block_trailer)
        max_size = format.block_size - trailer_size

        end = (offset + len(buf)) // format.block_align * format.block_align
        while (i := end - trailer_size - offset) >= 0:
            # A trailer starts with the size of the data, which already excludes almost everything that is not a trailer
            if 0 < (size := u16(buf[i : i + 2])) <= max_size:
                trailer = format.block_trailer(buf[i : i + trailer_size])
                start = end - allocated_size(size, format)
                if start >= 0 and trailer.wSig == compute_signature(start, trailer.bid):
                    size_inflated = getattr(trailer, "cbInflated", size)
                    block = Block(self.pff, trailer.bid & ~c_ndb.BID_RESERVED, start, size, size_inflated)
                    if block.is_valid():
                        yield block

                        # There can not be another block inside of this one
                        end = start
                        continue

            end -= format.block_align
