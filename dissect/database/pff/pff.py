from __future__ import annotations

import io
import logging
from collections import defaultdict
from functools import cached_property, lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO, TypeVar

from dissect.database.pff.c_ndb import c_ndb
from dissect.database.pff.exception import InvalidDatabase
from dissect.database.pff.ltp import PropertyContext
from dissect.database.pff.messaging import PropertyNames, PSTFolder, PSTMessage, PSTObject
from dissect.database.pff.ndb import FORMATS, UNICODE, UNICODE_4K, BTPage, Page, Recovery, parse
from dissect.database.pff.property import PROPERTY_TAGS

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.database.pff.ndb import Block, Format, NBTEntry, Node

log = logging.getLogger(__name__)


T = TypeVar("T", bound=PSTObject)


class PFF:
    """Microsoft Outlook Personal Folder File (PFF) implementation.

    Commonly used by Microsoft Outlook and Exchange to store emails, calendar items, tasks, etc. This is the format of
    both PST and OST files.

    Items that do not exist anymore are recovered from the unused space in the file. By default these are returned
    together with the items that do exist, see :attr:`PSTObject.is_deleted` to tell them apart.

    Args:
        fh: The path of or file-like object of the archive.
        code_page: The code page of text for which the archive does not specify one. This is only used in the ANSI
            format of Outlook 2002 and earlier, for example for the names of folders.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/141923d5-15ab-4ef1-a524-6dce75aae546
        - https://github.com/microsoft/outlook-pst-rs
        - https://github.com/libyal/libpff/blob/main/documentation/Personal%20Folder%20File%20(PFF)%20format.asciidoc
        - https://github.com/pst-format/libpst/blob/main/src/libpst.c
        - https://github.com/Jmcleodfoss/pstreader/blob/master/pst/README.md
        - https://www.five-ten-sg.com/libpst/rn01re05.html
        - https://github.com/pst-format/libpst
        - https://github.com/rjohnsondev/java-libpst/tree/develop/src/main/java/com/pff
    """

    def __init__(self, fh: Path | BinaryIO, code_page: int = 1252):
        if isinstance(fh, Path):
            self.path = fh
            self.fh = self.path.open("rb")
        else:
            self.path = None
            self.fh = fh
        self.code_page = code_page

        self.end_of_file = self.fh.seek(0, io.SEEK_END)
        self.fh.seek(0)
        self.header = parse(c_ndb.Header, self.fh)

        if self.header.dwMagic != b"!BDN":
            raise InvalidDatabase(f"Invalid file header signature {self.header.dwMagic!r}")

        self.version = self.header.wVer
        if self.version not in FORMATS and self.version < c_ndb.Version.UNICODE_64_2:
            raise InvalidDatabase(f"Unsupported version {self.version!r}")

        # According to the specification, all versions from 23 are in the Unicode format
        self.format: Format = FORMATS.get(self.version, UNICODE)
        self.header_cont = parse(self.format.header, self.fh)

        if self.version not in FORMATS:
            log.warning("Untested version %d, this might produce unexpected results", self.version)

            # The version does not tell the size of the pages, but the type in the trailer of the root page does
            if Page(self, self.header_cont.root.BREFNBT.ib).type != c_ndb.PageType.NBT:
                self.format = UNICODE_4K

        self.encoding = self.header_cont.bCryptMethod
        self.size = self.header_cont.root.ibFileEof

        self.get_page = lru_cache(1024)(self.get_page)
        self.get_node = lru_cache(1024)(self.get_node)
        self.get_block = lru_cache(1024)(self.get_block)
        self.get_folder = lru_cache(1024)(self.get_folder)

        # Node BTree (NBT) and Block BTree (BBT) root
        self.nbt_root = self._get_root(self.header_cont.root.BREFNBT, c_ndb.PageType.NBT)
        self.bbt_root = self._get_root(self.header_cont.root.BREFBBT, c_ndb.PageType.BBT)

    def __repr__(self) -> str:
        return f"<PFF fh='{self.path or self.fh!s}' version={self.version.name or self.version.value!r} encoding={self.encoding.name!r} size=0x{self.size:x}>"  # noqa: E501

    @cached_property
    def recovery(self) -> Recovery:
        """The nodes and blocks that are not in use anymore. This goes through all unused space in the file once."""
        return Recovery(self)

    def read(self, offset: int, size: int) -> bytes:
        """Read data from the file. If the archive is damaged, this can be outside of the file."""
        if offset + size > self.end_of_file:
            raise InvalidDatabase(f"Offset 0x{offset:x} is outside of the file")
        self.fh.seek(offset)
        return self.fh.read(size)

    def _get_root(self, ref: c_ndb.BREF_A | c_ndb.BREF_U, type: c_ndb.PageType) -> BTPage:
        """Get the root page of a BTree.

        If the header is outdated, the space of the page can already be used for another page of the BTree.
        """
        page = self.get_page(ref.ib)
        if page.type != type:
            raise InvalidDatabase(f"Page at offset 0x{ref.ib:x} is not a page of the {type.name}")

        if page.bid != ref.bid:
            log.warning(
                "Root page of the %s has BID 0x%x instead of 0x%x, items might be missing or marked as deleted",
                type.name,
                page.bid,
                ref.bid,
            )
        return page

    def get_page(self, offset: int) -> BTPage:
        """Get the BTree page at the given offset."""
        return BTPage(self, offset)

    def get_node(self, nid: int) -> NBTEntry | None:
        """Get the current state of the node with the given NID."""
        return self.nbt_root.find(nid)

    def get_block(self, bid: int) -> Block | None:
        """Get the block with the given BID.

        A block that is not in use anymore is only returned if it is still intact.
        """
        bid &= ~c_ndb.BID_RESERVED
        if (entry := self.bbt_root.find(bid)) is not None:
            return entry.block
        return self.recovery.blocks.get(bid)

    @cached_property
    def property_names(self) -> PropertyNames:
        """The names of the properties in the archive."""
        return PropertyNames(self._newest(PSTObject, c_ndb.NIDType.NAME_TO_ID_MAP))

    @cached_property
    def store(self) -> PSTObject:
        """The message store, which has the properties of the archive itself.

        References:
            - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/aa0539bd-e7bf-4cec-8bde-0b87c2a86baf
        """
        if (store := self._newest(PSTObject, c_ndb.NIDType.MESSAGE_STORE)) is None:
            raise InvalidDatabase("Archive does not have a message store")
        return store

    def root(self) -> PSTFolder:
        """Return the root folder, which is the folder that all other folders are in."""
        if (root := self.get_folder(c_ndb.NIDType.ROOT_FOLDER)) is None:
            raise InvalidDatabase("Archive does not have a root folder")
        return root

    def folder(self, path: str) -> PSTFolder | None:
        """Return a folder by name or path, or ``None`` if there is no such folder.

        If there is more than one, the folder that is closest to the root folder is returned. A folder that does not
        exist anymore is only returned if there is no other folder.

        Args:
            path: The name of the folder, optionally with the folders that it is in. For example ``Inbox`` or
                ``Personal Folders/Inbox``. Not case-sensitive.
        """
        path = f"/{path.strip('/')}".casefold()
        folders = [folder for folder in self.folders(deleted=False) if f"/{folder.path}".casefold().endswith(path)]
        if not folders:
            folders = [folder for folder in self.folders() if f"/{folder.path}".casefold().endswith(path)]
        return min(folders, key=lambda folder: folder.path.count("/"), default=None)

    def get_folder(self, nid: int) -> PSTFolder | None:
        """Get the folder with the given NID, which can also be a folder that does not exist anymore."""
        return self._newest(PSTFolder, nid)

    def get_message(self, nid: int) -> PSTMessage | None:
        """Get the message with the given NID, which can also be a message that does not exist anymore."""
        return self._newest(PSTMessage, nid)

    def folders(self, parent: PSTFolder | None = None, *, deleted: bool = True) -> Iterator[PSTFolder]:
        """Yield all folders in the archive, including the root folder.

        Args:
            parent: Only yield the folders that are directly in this folder.
            deleted: Whether to include folders that do not exist anymore.
        """
        yield from self._objects(
            PSTFolder, (c_ndb.NIDType.NORMAL_FOLDER, c_ndb.NIDType.SEARCH_FOLDER), parent, deleted=deleted
        )

    def messages(self, parent: PSTFolder | None = None, *, deleted: bool = True) -> Iterator[PSTMessage]:
        """Yield all messages in the archive, which includes other kinds of items such as appointments and contacts.

        Every message is only returned in its newest version, see :meth:`PSTObject.versions` for the older ones.
        Messages that do not exist anymore are returned last. For some of these it is not known which folder they were
        in.

        Args:
            parent: Only yield the messages that are directly in this folder.
            deleted: Whether to include messages that do not exist anymore.
        """
        yield from self._messages(c_ndb.NIDType.NORMAL_MESSAGE, parent, deleted=deleted)

    def associated(self, parent: PSTFolder | None = None, *, deleted: bool = True) -> Iterator[PSTMessage]:
        """Yield all folder associated information (FAI) messages in the archive, which are hidden and mostly settings.

        Args:
            parent: Only yield the messages that are directly in this folder.
            deleted: Whether to include messages that do not exist anymore.
        """
        yield from self._messages(c_ndb.NIDType.ASSOC_MESSAGE, parent, deleted=deleted)

    def _messages(self, type: c_ndb.NIDType, parent: PSTFolder | None, *, deleted: bool) -> Iterator[PSTMessage]:
        keys = set()
        for message in self._objects(PSTMessage, (type,), parent, deleted=deleted):
            keys.add(message.get("PidTagSearchKey", raw=True))
            yield message

        if not deleted or parent is not None:
            return

        for key, nodes in self.loose_messages.items():
            if key in keys:
                # This is an older version of a message that is already found
                continue

            message = PSTMessage.from_node(self, nodes[0])
            if message.is_associated == (type == c_ndb.NIDType.ASSOC_MESSAGE):
                yield message

    @cached_property
    def loose_messages(self) -> dict[bytes | int, list[Node]]:
        """The messages that no node refers to, from new to old by their search key (or by their BID without one)."""
        message_class, _ = PROPERTY_TAGS["PidTagMessageClass"]
        search_key, _ = PROPERTY_TAGS["PidTagSearchKey"]

        messages = defaultdict(list)
        for node in sorted(self.recovery.loose, key=lambda node: node.bid_data, reverse=True):
            try:
                properties = PropertyContext(node)
                if message_class in properties:
                    messages[properties.raw(search_key) if search_key in properties else node.bid_data].append(node)
            except InvalidDatabase:  # noqa: PERF203
                # This is something else than properties
                continue
        return messages

    def _objects(
        self, cls: type[T], types: tuple[c_ndb.NIDType, ...], parent: PSTFolder | None = None, *, deleted: bool
    ) -> Iterator[T]:
        """Yield the newest version of all objects with the given types of NIDs, those that still exist first."""
        for nid in self._nids(parent.node.nid if parent is not None else None, deleted=deleted):
            if nid & c_ndb.NID_TYPE_MASK in types and (obj := self._newest(cls, nid, deleted=deleted)) is not None:
                yield obj

    def _nids(self, parent: int | None, *, deleted: bool) -> Iterator[int]:
        """Yield the NIDs of all nodes, or only of the nodes in the given parent."""
        if parent is None:
            yield from (node.nid for node in self.nbt_root)
        else:
            yield from self._children.get(parent, ())

        # This is only reached if everything that still exists is not enough, as it takes longer
        if deleted:
            yield from self._deleted_children.get(parent, ())

    @cached_property
    def _children(self) -> dict[int, list[int]]:
        """The NIDs of all nodes by the NID of their parent."""
        children = defaultdict(list)
        for node in self.nbt_root:
            # The root folder is its own parent
            if node.nid != node.nid_parent:
                children[node.nid_parent].append(node.nid)
        return children

    @cached_property
    def _deleted_children(self) -> dict[int | None, list[int]]:
        """The NIDs of all nodes that do not exist anymore by the NID of their parent, and for ``None`` those of all."""
        children = defaultdict(list)
        for nid, states in self.recovery.nodes.items():
            if self.get_node(nid) is None:
                children[None].append(nid)
                children[states[0].nid_parent].append(nid)
        return children

    def _newest(self, cls: type[T], nid: int, *, deleted: bool = True) -> T | None:
        """Return the newest version of an object that can be read, or ``None`` if there is none."""
        for node in self._states(nid, deleted=deleted):
            try:
                return cls.from_node(self, node)
            except InvalidDatabase as e:  # noqa: PERF203
                log.warning("Unable to read node 0x%x: %s", nid, e)
        return None

    def _states(self, nid: int, *, deleted: bool) -> Iterator[NBTEntry]:
        """Yield all states of a node, from new to old."""
        if (node := self.get_node(nid)) is not None:
            yield node
        if deleted:
            yield from self.recovery.nodes.get(nid, ())
