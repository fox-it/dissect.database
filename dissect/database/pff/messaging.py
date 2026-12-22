from __future__ import annotations

import io
import logging
from collections import Counter
from datetime import datetime, timezone
from functools import cached_property
from typing import TYPE_CHECKING, BinaryIO, ClassVar, TypeVar
from uuid import UUID

from dissect.database.pff.c_ltp import c_ltp
from dissect.database.pff.c_msg import c_msg
from dissect.database.pff.c_ndb import c_ndb
from dissect.database.pff.exception import InvalidDatabase
from dissect.database.pff.ltp import PropertyContext, TableContext, code_page_encoding, decode_value
from dissect.database.pff.ndb import NBTEntry, Node, parse
from dissect.database.pff.property import NAMED_PROPERTIES, PROPERTY_TAGS, PS_PUBLIC_STRINGS
from dissect.database.pff.util.compression import lzfu_decompress
from dissect.database.pff.util.eml import to_email

if TYPE_CHECKING:
    from collections.abc import Iterator
    from email.message import EmailMessage

    from typing_extensions import Self

    from dissect.database.pff.ltp import Properties, PropertyValue
    from dissect.database.pff.pff import PFF

log = logging.getLogger(__name__)

T = TypeVar("T")


PS_MAPI = UUID("00020328-0000-0000-c000-000000000046")


def _tag_names() -> dict[tuple[int, c_ltp.PropertyType], str]:
    """Return the name of all tagged properties by ID and type, without those that have more than one name."""
    names = {tag: name for name, tag in PROPERTY_TAGS.items()}
    for tag, count in Counter(PROPERTY_TAGS.values()).items():
        if count > 1:
            del names[tag]

    # Every string can also be an 8-bit string
    for (id, type), name in list(names.items()):
        if type == c_ltp.PropertyType.STRING:
            names.setdefault((id, c_ltp.PropertyType.STRING8), name)
        elif type == c_ltp.PropertyType.MULTIPLE_STRING:
            names.setdefault((id, c_ltp.PropertyType.MULTIPLE_STRING8), name)
    return names


TAG_NAMES = _tag_names()
NAMED_NAMES = {key: name for name, key in NAMED_PROPERTIES.items()}


class PropertyNames:
    """The names of all properties in an archive.

    Tagged properties (below 0x8000) have the same ID in every archive. A named property is identified by a property set
    with either a numerical ID or a name, and the archive has a map with the property ID that it uses for each of them.

    Args:
        obj: The object with the map of named properties, ``None`` if there is none.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/e17e195d-0454-4b9b-b398-c9127a26a678
        - https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/cc9d955b-1492-47de-9dce-5bdea80a3323
    """

    def __init__(self, obj: PSTObject | None):
        self.named: dict[int, tuple[UUID | None, int | str]] = {}
        """The property set and the numerical ID or name of all named properties, by property ID."""

        if obj is not None:
            self._read(obj)

        strings = Counter(key for _, key in self.named.values() if isinstance(key, str))
        self._ids: dict[str, int] = {}
        self._names: dict[int, str] = {}
        for id, (guid, key) in self.named.items():
            if isinstance(key, int):
                name = f"{{{guid}}}/0x{key:04x}"
            else:
                name = key if strings[key] == 1 else f"{{{guid}}}/{key}"
            self._ids[name] = id
            self._names[id] = NAMED_NAMES.get((guid, key), name)

        # The canonical names take precedence
        self._ids.update((name, id) for id, name in self._names.items())

    def _read(self, obj: PSTObject) -> None:
        # The property sets, the entries and the names, see PidTagNameidStreamGuid and the two properties after it
        guids, entries, strings = (obj.get(id, raw=True) or b"" for id in (0x0002, 0x0003, 0x0004))
        sets = [None, PS_MAPI, PS_PUBLIC_STRINGS]
        sets.extend(UUID(bytes_le=guids[i : i + 16]) for i in range(0, len(guids) - 15, 16))

        for entry in c_msg.NameID[len(entries) // len(c_msg.NameID)](entries):
            id = c_msg.NAMED_PROPERTY_ID + entry.wPropIdx
            key = entry.dwPropertyID
            try:
                if entry.N:
                    key = parse(c_msg.NameIDString, strings[key : key + c_msg.MAX_NAME_SIZE]).wzName
                self.named[id] = (sets[entry.wGuid], key)
            except (IndexError, InvalidDatabase) as e:
                log.warning("Skipping damaged named property 0x%04x: %s", id, e)

    def id(self, name: str) -> int | None:
        """Return the ID of a property, or ``None`` if this archive does not use it.

        Args:
            name: Any name that :meth:`name` can return, or the own name of a named property. An ``AttributeError`` is
                raised for a canonical name that does not exist.
        """
        if name in PROPERTY_TAGS:
            return PROPERTY_TAGS[name][0]
        if name in self._ids:
            return self._ids[name]
        if name.startswith("0x"):
            return int(name, 16)
        if name.startswith(("PidTag", "PidLid", "PidName")) and name not in NAMED_PROPERTIES:
            raise AttributeError(f"Unknown property: {name!r}")
        return None

    def name(self, id: int, type: c_ltp.PropertyType) -> str:
        """Return the name of a property.

        This is the canonical name if there is one for a property with this ID and type. Otherwise it is the own name of
        a named property (``x-originating-ip`` or ``{00062008-0000-0000-c000-000000000046}/0x8530``) or just the ID
        (``0x6619``).
        """
        return self._names.get(id) or TAG_NAMES.get((id, type)) or f"0x{id:04x}"


class PSTObject:
    """Base class for all objects in the messaging layer. Every object is a collection of properties.

    Args:
        pff: The archive that the object is in.
        node: The node that the object is stored in.
        properties: The properties of the object, read from the node if not given.
        parent: The object that this object is a part of. For folders and messages this follows from the node.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/36c1290e-8b1b-4d8c-91e1-d9fb3147c11c
    """

    def __init__(self, pff: PFF, node: Node, properties: Properties | None = None, *, parent: PSTObject | None = None):
        self.pff = pff
        self.node = node
        self.properties = PropertyContext(node) if properties is None else properties
        self._parent = parent

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} {self.__repr_body__()}{' (deleted)' if self.is_deleted else ''}>"

    def __repr_body__(self) -> str:
        return f"nid=0x{self.node.nid:x}"

    @classmethod
    def from_node(cls, pff: PFF, node: Node, *, parent: PSTObject | None = None) -> Self:
        """Create an object from a node.

        Args:
            pff: The archive that the object is in.
            node: The node that the object is stored in.
            parent: The object that this object is a part of.
        """
        return cls(pff, node, parent=parent)

    def get(self, name: str | int, *, raw: bool = False) -> PropertyValue:
        """Return the value of a property, or ``None`` if the object does not have it.

        This is also ``None`` if the value can not be read. That is logged, unless the object is recovered. In that case
        it is not unusual that a part of the data is gone.

        Args:
            name: The name or ID of the property. A name is either canonical (``PidTagSubject``) or the own name of a
                named property (``x-originating-ip``).
            raw: Whether to return the value without decoding it.

        References:
            - https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/f6ab1613-aefe-447d-a49c-18217230b148
        """
        id = self.pff.property_names.id(name) if isinstance(name, str) else name
        if id is None or id not in self.properties:
            return None

        encoding = None
        if self.properties.type(id) in (c_ltp.PropertyType.STRING8, c_ltp.PropertyType.MULTIPLE_STRING8) and not raw:
            encoding = self._html_encoding if id == PROPERTY_TAGS["PidTagBodyHtml"][0] else self._text_encoding

        try:
            value = self.properties.raw(id) if raw else self.properties.get(id, encoding)
        except InvalidDatabase as e:
            self._log_unreadable(f"property 0x{id:04x}", e)
            return None

        # The subject starts with a marker and the length of the prefix, such as "RE: "
        # https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5959edb3-3fb0-4e35-a0dc-c043cd888fdd
        if id == PROPERTY_TAGS["PidTagSubject"][0] and isinstance(value, str) and value.startswith("\x01"):
            value = value[2:]
        return value

    def _value(self, type: type[T], *names: str) -> T | None:
        """Return the first value of the given properties that has the given type and is not an empty string.

        A property has another type than expected if the archive is damaged.
        """
        for name in names:
            if isinstance(value := self.get(name), type) and value != "":
                return value
        return None

    def _log_unreadable(self, part: str, e: Exception | str) -> None:
        """Log that a part of the object can not be read, which is only a problem if the object is not recovered."""
        level = logging.DEBUG if self.node.recovered else logging.WARNING
        log.log(level, "Unable to read %s of node 0x%x: %s", part, self.node.nid, e)

    @cached_property
    def _text_encoding(self) -> str:
        """The encoding of 8-bit strings, which is what archives in the ANSI format have."""
        return code_page_encoding(self._code_page("PidTagMessageCodepage") or self.pff.code_page)

    @cached_property
    def _html_encoding(self) -> str:
        """The encoding of the HTML body, which is not stored as Unicode in any of the formats."""
        return code_page_encoding(self._code_page("PidTagInternetCodepage") or self.pff.code_page)

    def _code_page(self, name: str) -> int | None:
        """Return the code page in a property of this object, or else of the object that this object is a part of."""
        # This does not use the type of the property. If it is damaged, a code page might be needed to decode the value.
        code_page = decode_value(c_ltp.PropertyType.INTEGER32, self.get(name, raw=True) or b"")
        if code_page is None and self._parent is not None:
            return self._parent._code_page(name)
        return code_page

    def as_dict(self) -> dict[str, PropertyValue]:
        """Return all properties as a dictionary. Properties for which there is no name are listed by their ID."""
        names = self.pff.property_names
        return {names.name(id, self.properties.type(id)): self.get(id) for id in self.properties}

    @cached_property
    def parent(self) -> PSTObject | None:
        """The object that this object is in, ``None`` if there is none or if it is not known.

        This is a folder for folders and messages, a message for recipients and attachments, and an attachment for an
        embedded message.
        """
        if self._parent is not None:
            return self._parent
        if isinstance(self.node, NBTEntry) and self.node.nid_parent != self.node.nid:
            return self.pff.get_folder(self.node.nid_parent)
        return None

    @property
    def is_deleted(self) -> bool:
        """Return whether the object does not exist anymore, but was recovered from the unused space in the archive.

        Objects in the Deleted Items folder still exist. The same goes for objects that have an older version.
        """
        if self._parent is not None:
            return self._parent.is_deleted
        return self.node.recovered and self.pff.get_node(self.node.nid) is None

    @property
    def is_partial(self) -> bool:
        """Return whether a part of the object is gone, for example the body or an attachment of a message."""
        return not (self.node.is_complete() and (isinstance(self.node, NBTEntry) or self._parent is not None))

    def versions(self) -> Iterator[Self]:
        """Yield all older versions of the object that can still be recovered, from new to old.

        Every change to the properties results in a new version, and so does moving the object to another folder.
        Recipients, attachments and embedded messages only have the versions of the message that they are in.
        """
        if self._parent is not None:
            return

        nodes = [node for node in self._old_nodes() if not self.node.recovered or _age(node) < _age(self.node)]
        for node in sorted(nodes, key=_age, reverse=True):
            try:
                yield self.from_node(self.pff, node)
            except InvalidDatabase as e:  # noqa: PERF203
                log.warning("Unable to read an older version of node 0x%x: %s", self.node.nid, e)

    def _is_inside(self, node: Node) -> bool:
        """Return whether this object is a part of the object that is stored in the given node."""
        obj = self
        while obj is not None:
            if obj.node.bid_data == node.bid_data:
                return True
            obj = obj._parent
        return False

    def _old_nodes(self) -> list[Node]:
        return self.pff.recovery.nodes.get(self.node.nid, [])

    def _subnodes(self, type: c_ndb.NIDType) -> Iterator[Node]:
        """Yield all subnodes with the given NID or type of NID."""
        try:
            subnodes = self.node.subnodes
        except InvalidDatabase as e:
            self._log_unreadable("subnodes", e)
            return

        yield from (node for nid, node in subnodes.items() if type in (nid, nid & c_ndb.NID_TYPE_MASK))


def _age(node: Node) -> tuple[int, int]:
    """Return a key to sort the states of a node from old to new."""
    # BIDs are given out in order. If only the folder is different the data is the same, but then the page is newer.
    return node.bid_data, node.parent_page.bid if isinstance(node, NBTEntry) else 0


class PSTFolder(PSTObject):
    """A folder in an archive.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/dee5b9d0-5513-4c5e-94aa-8bd28a9350b2
    """

    def __repr_body__(self) -> str:
        return f"path={self.path!r}"

    @property
    def name(self) -> str:
        """The name of the folder, which is empty for the root folder."""
        return self._value(str, "PidTagDisplayName") or ""

    @property
    def path(self) -> str:
        """The names of all folders from the root folder up to this folder, separated by a slash."""
        folders = {}
        folder = self
        while folder is not None and folder.node.nid not in folders:
            folders[folder.node.nid] = folder.name
            folder = folder.parent
        return "/".join(name for name in reversed(folders.values()) if name)

    @property
    def is_search_folder(self) -> bool:
        """Return whether this is a search folder, which refers to messages in other folders."""
        return self.node.type == c_ndb.NIDType.SEARCH_FOLDER

    def folders(self, *, deleted: bool = True) -> Iterator[PSTFolder]:
        """Yield all folders that are directly in this folder.

        Args:
            deleted: Whether to include folders that do not exist anymore.
        """
        yield from self.pff.folders(self, deleted=deleted)

    def messages(self, *, deleted: bool = True) -> Iterator[PSTMessage]:
        """Yield all messages that are directly in this folder.

        A message that does not exist anymore is in the folder that it was in last. There are no messages in a search
        folder, because these are in other folders.

        Args:
            deleted: Whether to include messages that do not exist anymore.
        """
        yield from self.pff.messages(self, deleted=deleted)

    def associated(self, *, deleted: bool = True) -> Iterator[PSTMessage]:
        """Yield all folder associated information (FAI) messages in this folder, which are hidden and mostly settings.

        Args:
            deleted: Whether to include messages that do not exist anymore.
        """
        yield from self.pff.associated(self, deleted=deleted)


class PSTMessage(PSTObject):
    """A message in an archive, e.g. an email or any kind of item in a folder.

    There are subclasses for a number of message classes. These are also used for all message classes below it, for
    example :class:`PSTContact` for ``IPM.Contact.Company``.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/1042af37-aaa4-4edc-bffd-90a1ede24188
    """

    # Subclasses must override this to specify their message classes
    __message_classes__: tuple[str, ...]
    """The values of PidTagMessageClass that this class is for."""

    # All known message classes
    __known_classes__: ClassVar[dict[str, type[PSTMessage]]] = {}

    def __init_subclass__(cls):
        cls.__known_classes__.update((message_class.lower(), cls) for message_class in cls.__message_classes__)

    def __repr_body__(self) -> str:
        return (
            f"date={self.date!s} type={self.message_class!r} sender={self.sender_email_address} "
            f"recipients={[r.email_address for r in self.recipients()]} subject={self.subject!r}"
        )

    @classmethod
    def from_node(cls, pff: PFF, node: Node, *, parent: PSTObject | None = None) -> PSTMessage:
        """Create a message from a node, with the subclass that belongs to the message class.

        Args:
            pff: The archive that the message is in.
            node: The node that the message is stored in.
            parent: The attachment that this message is embedded in.
        """
        message = PSTMessage(pff, node, parent=parent)

        name = (message.message_class or "").lower()
        while name:
            if (known_class := cls.__known_classes__.get(name)) is not None:
                return known_class(pff, node, message.properties, parent=parent)
            name = name.rpartition(".")[0]
        return message

    def _old_nodes(self) -> list[Node]:
        # There can also be older versions that no node refers to anymore, those are recognized by their search key
        nodes = self.pff.loose_messages.get(self.get("PidTagSearchKey", raw=True), [])
        return super()._old_nodes() + [Node(self.pff, self.node.nid, n.bid_data, 0, recovered=True) for n in nodes]

    def recipients(self) -> Iterator[PSTRecipient]:
        """Yield all recipients of the message.

        If these are gone, the message itself still has their names in ``PidTagDisplayTo``, ``PidTagDisplayCc`` and
        ``PidTagDisplayBcc``.
        """
        for node in self._subnodes(c_ndb.NIDType.MESSAGE_RECIPIENT_TABLE):
            try:
                for row in TableContext(node):
                    yield PSTRecipient(self.pff, node, row, parent=self)
            except InvalidDatabase as e:  # noqa: PERF203
                self._log_unreadable("recipients", e)

    def attachments(self) -> Iterator[PSTAttachment]:
        """Yield all attachments of the message."""
        for node in self._subnodes(c_ndb.NIDType.ATTACHMENT):
            try:
                yield PSTAttachment(self.pff, node, parent=self)
            except InvalidDatabase as e:  # noqa: PERF203
                self._log_unreadable(f"attachment 0x{node.nid:x}", e)

    def as_email(self) -> EmailMessage:
        """Return the message as a standard email message, of which the bytes can be written to an ``.eml`` file.

        It has the original headers if the archive has these, the body in every available format, and the attachments.
        """
        return to_email(self)

    # Some commonly used properties, for convenience and type hinting
    # TODO: Rename message_class to type
    @property
    def message_class(self) -> str | None:
        """The message class, which is the kind of item that this is. For example ``IPM.Note`` for an email."""
        return self._value(str, "PidTagMessageClass")

    @property
    def flags(self) -> c_msg.MessageFlags:
        """The flags of the message."""
        return c_msg.MessageFlags(self._value(int, "PidTagMessageFlags") or 0)

    @property
    def is_read(self) -> bool:
        """Return whether the message is marked as read."""
        return c_msg.MessageFlags.READ in self.flags

    @property
    def is_associated(self) -> bool:
        """Return whether this is a folder associated information (FAI) message, which Outlook does not show."""
        return c_msg.MessageFlags.ASSOCIATED in self.flags

    @property
    def subject(self) -> str | None:
        """The subject, including a prefix such as ``RE:``."""
        return self._value(str, "PidTagSubject")

    @property
    def sender_name(self) -> str | None:
        """The name of the sender."""
        return self._value(str, "PidTagSenderName", "PidTagSentRepresentingName")

    # TODO: Rename to sender_address
    @property
    def sender_email_address(self) -> str | None:
        """The email address of the sender, which can also be an address within Exchange (``/O=.../CN=...``)."""
        return self._value(
            str,
            "PidTagSenderSmtpAddress",
            "PidTagSenderEmailAddress",
            "PidTagSentRepresentingSmtpAddress",
            "PidTagSentRepresentingEmailAddress",
        )

    @property
    def date(self) -> datetime | None:
        """The time at which the message was sent. If it was not sent, the time at which it was received or created."""
        return self.client_submit_time or self.delivery_time or self.creation_time

    @property
    def client_submit_time(self) -> datetime | None:
        """The time at which the sender sent the message."""
        return self._value(datetime, "PidTagClientSubmitTime")

    @property
    def delivery_time(self) -> datetime | None:
        """The time at which the message was received."""
        return self._value(datetime, "PidTagMessageDeliveryTime")

    @property
    def creation_time(self) -> datetime | None:
        """The time at which the message was created in the archive or mailbox."""
        return self._value(datetime, "PidTagCreationTime")

    @property
    def modification_time(self) -> datetime | None:
        """The time at which the message was last changed."""
        return self._value(datetime, "PidTagLastModificationTime")

    @property
    def transport_headers(self) -> str | None:
        """The original headers of a message that was received over the internet."""
        return self._value(str, "PidTagTransportMessageHeaders")

    @property
    def body(self) -> str | None:
        """The body as plain text."""
        return self._value(str, "PidTagBody")

    @property
    def html_body(self) -> str | None:
        """The body as HTML. The character set in the HTML itself can be outdated, as the text is already decoded."""
        if (value := self._value(bytes, "PidTagHtml")) is not None:
            return value.decode(self._html_encoding, errors="backslashreplace")
        return self._value(str, "PidTagHtml")

    @property
    def rtf_body(self) -> bytes | None:
        """The body as Rich Text Format (RTF)."""
        if (value := self._value(bytes, "PidTagRtfCompressed")) is None:
            return None

        try:
            return lzfu_decompress(value)
        except ValueError as e:
            self._log_unreadable("RTF body", e)
            return None


class PSTAppointment(PSTMessage):
    """An appointment or meeting in a calendar.

    References:
        - https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxocal/1c5c5d15-9660-4a56-844b-5e854e24ca16
    """

    # The second one is an exception to a recurring appointment, which is embedded in that appointment
    __message_classes__ = ("IPM.Appointment", "IPM.OLE.CLASS.{00061055-0000-0000-C000-000000000046}")

    @property
    def start(self) -> datetime | None:
        """The start of the appointment, or of the first one if it is recurring."""
        return self._value(datetime, "PidLidAppointmentStartWhole")

    @property
    def end(self) -> datetime | None:
        """The end of the appointment, or of the first one if it is recurring."""
        return self._value(datetime, "PidLidAppointmentEndWhole")

    @property
    def location(self) -> str | None:
        """The location of the appointment."""
        return self._value(str, "PidLidLocation")

    @property
    def is_recurring(self) -> bool:
        """Return whether this is a recurring appointment."""
        return bool(self.get("PidLidRecurring"))


class PSTContact(PSTMessage):
    """A contact in an address book.

    References:
        - https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxocntc/d9f3f9d3-e575-4fa2-825b-a5f999f396ee
    """

    __message_classes__ = ("IPM.Contact",)

    @property
    def display_name(self) -> str | None:
        """The full name of the contact."""
        return self._value(str, "PidTagDisplayName")

    @property
    def email_addresses(self) -> list[str]:
        """The email addresses of the contact, of which there are at most three."""
        names = ("PidLidEmail1EmailAddress", "PidLidEmail2EmailAddress", "PidLidEmail3EmailAddress")
        return [address for name in names if (address := self._value(str, name))]


class PSTTask(PSTMessage):
    """A task.

    References:
        - https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxotask/8d24e194-b321-4879-bbff-a47dfa1c2c48
        - https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxotask/368f2f64-131b-414e-a23c-c7a18cbd9a23
    """

    __message_classes__ = ("IPM.Task",)

    # The value of a date that is not set
    NO_DATE = datetime(4501, 1, 1, tzinfo=timezone.utc)

    @property
    def start(self) -> datetime | None:
        """The date on which the task starts. This is in the time zone of the user, although it is returned as UTC."""
        return value if (value := self._value(datetime, "PidLidTaskStartDate")) != self.NO_DATE else None

    @property
    def due(self) -> datetime | None:
        """The date on which the task has to be complete. This is in the time zone of the user, like :attr:`start`."""
        return value if (value := self._value(datetime, "PidLidTaskDueDate")) != self.NO_DATE else None

    @property
    def completed(self) -> datetime | None:
        """The date on which the task was completed, which is the time in UTC at which that date started."""
        return self._value(datetime, "PidLidTaskDateCompleted")

    @property
    def status(self) -> c_msg.TaskStatus | None:
        """The status of the task."""
        return c_msg.TaskStatus(value) if (value := self._value(int, "PidLidTaskStatus")) is not None else None

    @property
    def owner(self) -> str | None:
        """The name of the owner of the task."""
        return self._value(str, "PidLidTaskOwner")


class PSTNote(PSTMessage):
    """A sticky note, of which the body is the text on the note.

    References:
        - https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxonote/57c943ca-852c-4dca-b291-deecf24454af
    """

    __message_classes__ = ("IPM.StickyNote",)

    @property
    def color(self) -> c_msg.NoteColor | None:
        """The color of the note."""
        return c_msg.NoteColor(value) if (value := self._value(int, "PidLidNoteColor")) is not None else None


class PSTJournal(PSTMessage):
    """An entry in the journal, which is an activity such as a phone call.

    References:
        - https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxojrnl/6ea0f3ab-c04a-4d0e-9403-54c2a83a5d36
    """

    __message_classes__ = ("IPM.Activity",)

    @property
    def start(self) -> datetime | None:
        """The start of the activity."""
        return self._value(datetime, "PidLidLogStart")

    @property
    def end(self) -> datetime | None:
        """The end of the activity."""
        return self._value(datetime, "PidLidLogEnd")

    @property
    def type(self) -> str | None:
        """The type of the activity, for example ``Phone call``."""
        return self._value(str, "PidLidLogType")


class PSTAttachment(PSTObject):
    """An attachment of a message.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/46eb4828-c6a5-420d-a137-9ee36df317c1
    """

    def __repr_body__(self) -> str:
        return f"name={self.name!r} method={self.method.name} size={self.size}"

    @property
    def name(self) -> str | None:
        """The file name of the attachment, or the subject if it is an embedded message."""
        return self._value(str, "PidTagAttachLongFilename", "PidTagAttachFilename", "PidTagDisplayName")

    @property
    def method(self) -> c_msg.AttachMethod:
        """The way in which the attachment is stored."""
        return c_msg.AttachMethod(self._value(int, "PidTagAttachMethod") or 0)

    @property
    def flags(self) -> c_msg.AttachFlags:
        """The flags of the attachment."""
        return c_msg.AttachFlags(self._value(int, "PidTagAttachFlags") or 0)

    @property
    def mime_type(self) -> str | None:
        """The MIME type of the attachment."""
        return self._value(str, "PidTagAttachMimeTag")

    @property
    def content_id(self) -> str | None:
        """The ID with which the HTML body can refer to the attachment."""
        return self._value(str, "PidTagAttachContentId")

    @property
    def size(self) -> int | None:
        """The size of the data of the attachment, ``None`` if :meth:`open` is not possible."""
        try:
            return self.open().seek(0, io.SEEK_END)
        except (InvalidDatabase, ValueError):
            return None

    def open(self) -> BinaryIO:
        """Open the data of the attachment.

        A ``ValueError`` is raised if the attachment does not have any data, because it is an embedded message or refers
        to a file somewhere else.
        """
        id, _ = PROPERTY_TAGS["PidTagAttachDataBinary"]
        if self.method == c_msg.AttachMethod.EMBEDDED_MESSAGE or id not in self.properties:
            raise ValueError(f"Attachment {self.name!r} does not have data")
        return self.properties.open(id)

    @cached_property
    def embedded_message(self) -> PSTMessage | None:
        """The message that is attached, ``None`` if the attachment is not an embedded message."""
        id, _ = PROPERTY_TAGS["PidTagAttachDataObject"]
        if self.method != c_msg.AttachMethod.EMBEDDED_MESSAGE or id not in self.properties:
            return None

        try:
            node = self.properties.node(id)
            if self._is_inside(node):
                self._log_unreadable("embedded message", "it is attached in itself")
                return None
            return PSTMessage.from_node(self.pff, node, parent=self)
        except InvalidDatabase as e:
            self._log_unreadable("embedded message", e)
            return None


class PSTRecipient(PSTObject):
    """A recipient of a message.

    References:
        - https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/0e6d7ebd-c850-4772-ba9d-f5a642c9ff85
    """

    def __repr_body__(self) -> str:
        return f"type={self.type.name} name={self.name!r} email_address={self.email_address!r}"

    @property
    def type(self) -> c_msg.RecipientType:
        """Whether this is a To, Cc or Bcc recipient."""
        # The upper bits are only used to send a message again
        return c_msg.RecipientType((self._value(int, "PidTagRecipientType") or 0) & 0xFF)

    @property
    def name(self) -> str | None:
        """The name of the recipient."""
        return self._value(str, "PidTagDisplayName")

    @property
    def email_address(self) -> str | None:
        """The email address of the recipient, which can also be an address within Exchange (``/O=.../CN=...``)."""
        return self._value(str, "PidTagSmtpAddress", "PidTagEmailAddress")
