from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from io import BytesIO
from typing import TYPE_CHECKING
from uuid import UUID

import pytest
from dissect.cstruct import p16

from dissect.database.pff import PFF
from dissect.database.pff.c_msg import c_msg
from dissect.database.pff.c_ndb import c_ndb
from dissect.database.pff.messaging import PSTAppointment, PSTContact, PSTJournal, PSTMessage, PSTNote, PSTTask

if TYPE_CHECKING:
    from pathlib import Path


def test_path(welcome_pst: PFF, tmp_path: Path) -> None:
    """Test that an archive can also be opened by its path."""
    path = tmp_path / "archive.pst"
    path.write_bytes(welcome_pst.fh.getvalue())

    pst = PFF(path)
    assert pst.path == path
    assert [message.subject for message in pst.messages()] == ["Welcome to Microsoft Office Outlook 2003"]
    pst.fh.close()


@pytest.mark.parametrize("name", ["welcome_pst", "exchange_ost"])
def test_untested_version(name: str, request: pytest.FixtureRequest, caplog: pytest.LogCaptureFixture) -> None:
    """Test that an archive with an untested version is read with a warning, for both sizes of pages."""
    pff: PFF = request.getfixturevalue(name)

    # There is no public archive with such a version, so change it in the header of another one
    data = bytearray(pff.fh.getvalue())
    data[10:12] = p16(c_ndb.Version.UNICODE_64_WIP)

    untested = PFF(BytesIO(data))
    assert "Untested version 37" in caplog.text
    assert [folder.path for folder in untested.folders()] == [folder.path for folder in pff.folders()]


def test_folders(pst: PFF) -> None:
    """Test the tree of folders, and finding a folder by name or path."""
    assert pst.root().path == ""
    assert [folder.name for folder in pst.root().folders()] == [
        "SPAM Search Folder 2",
        "Top of Personal Folders",
        "Search Root",
        "IPM_VIEWS",
        "IPM_COMMON_VIEWS",
        "Freebusy Data",
        "Reminders",
        "To-Do Search",
        "ItemProcSearch",
        "Tracked Mail Processing",
    ]

    top = pst.folder("Top of Personal Folders")
    assert {folder.name: len(list(folder.messages())) for folder in top.folders()} == {
        "Deleted Items": 1,
        "Inbox": 10,
        "Outbox": 3,
        "Sent Items": 10,
        "Calendar": 0,
        "Contacts": 0,
        "Journal": 0,
        "Notes": 0,
        "Tasks": 0,
        "Drafts": 0,
        "RSS Feeds": 0,
        "Junk E-mail": 1,
    }

    inbox = pst.folder("inbox")
    assert inbox.path == "Top of Personal Folders/Inbox"
    assert inbox.parent.path == "Top of Personal Folders"
    assert pst.folder("Top of Personal Folders/Inbox").node is inbox.node
    assert pst.folder("Inbox/Top of Personal Folders") is None

    assert pst.folder("All Messages").is_search_folder
    assert not inbox.is_search_folder

    # Outlook does not show these
    associated = list(pst.folder("IPM_COMMON_VIEWS").associated())
    assert [message.subject for message in associated] == ["Unread Mail", "Large Mail", "Categorized Mail"]
    assert all(message.is_associated for message in associated)


def test_message(pst: PFF) -> None:
    """Test the values of a received email."""
    message = pst.get_message(0x200164)

    assert message.parent.name == "Inbox"
    assert message.message_class == "IPM.Note"
    assert message.is_read
    assert not message.is_associated
    assert not message.is_deleted
    assert not message.is_partial
    assert message.subject == "The backup information you requested...."
    assert message.sender_name == "Tyler Jennings"
    assert message.sender_email_address == "tylerjennings@alias.utsa.edu"
    assert message.client_submit_time == datetime(2009, 3, 11, 23, 53, 3, tzinfo=timezone.utc)
    assert message.delivery_time == datetime(2009, 3, 11, 23, 52, 56, tzinfo=timezone.utc)
    assert message.creation_time == datetime(2009, 3, 12, 0, 53, 8, 734000, tzinfo=timezone.utc)
    assert message.modification_time == datetime(2009, 3, 14, 17, 13, 1, 78000, tzinfo=timezone.utc)
    assert message.transport_headers.startswith("Received: from STUDENT17 ([192.168.201.82])\r\n")
    assert message.body == "Here is the backup information you requested.\r\n\r\n"
    assert "<p class=MsoNormal>Here is the backup information you requested&#8230;<o:p></o:p></p>" in message.html_body

    (recipient,) = message.recipients()
    assert recipient.type == c_msg.RecipientType.TO
    assert recipient.name == recipient.email_address == "joe.green@alias.utsa.edu"


def test_ansi_message(ansi_pst: PFF) -> None:
    """Test that text in the ANSI format is decoded with the code page of the message."""
    message = ansi_pst.get_message(0x202084)
    assert message.get("PidTagInternetCodepage") == 28591
    assert "© 2008 Cable News Network LP, LLLP." in message.body
    assert "© 2008 Cable News Network LP, LLLP." in message.html_body

    message = ansi_pst.get_message(0x2006A4)
    assert message.get("PidTagInternetCodepage") == 65001
    assert "World Café" in message.html_body


def test_attachments(pst: PFF) -> None:
    """Test the attachments of an email, one of which is another email."""
    (attachment,) = pst.get_message(0x200164).attachments()
    assert attachment.name == "PutCC#.zip"
    assert attachment.mime_type == "application/x-zip-compressed"
    assert attachment.method == c_msg.AttachMethod.BY_VALUE
    assert attachment.size == 1620855
    assert attachment.embedded_message is None

    # The hash is that of the data that libpff returns. This is stored in 199 blocks of 8176 bytes.
    fh = attachment.open()
    data = fh.read()
    assert hashlib.sha256(data).hexdigest() == "a552bf29a5719a4762e133205bb9a2618ef57154f28121ae31fb17d833080bf5"
    for offset, size in ((8170, 10), (8176, 8176), (100_000, 20_000), (1620850, 10)):
        fh.seek(offset)
        assert fh.read(size) == data[offset : offset + size]

    text, embedded = pst.get_message(0x200024).attachments()
    assert text.name == "details.txt"
    assert text.size == 290
    assert embedded.name == "hey (1.02 KB)"
    assert embedded.method == c_msg.AttachMethod.EMBEDDED_MESSAGE
    assert embedded.size is None
    with pytest.raises(ValueError, match="does not have data"):
        embedded.open()

    message = embedded.embedded_message
    assert message.parent is embedded
    assert message.subject == "hey"
    assert message.sender_email_address == "Joe.Green@alias.utsa.edu"
    assert [recipient.email_address for recipient in message.recipients()] == ["blckeagls@hotmail.com"]


def test_ole_attachments(ole_ost: PFF) -> None:
    """Test attachments that are OLE objects, which is how pictures are stored in an email with an RTF body."""
    attachments = list(ole_ost.get_message(0x214F04).attachments())
    assert {attachment.method for attachment in attachments} == {c_msg.AttachMethod.STORAGE}

    # The hashes are those of the data that libpff returns
    hashes = {attachment.name: hashlib.sha256(attachment.open().read()).hexdigest() for attachment in attachments}
    assert hashes == {
        "ATT51928": "649be6c7a31bd636537cc122ae5d9cbf6d8e0031d8bd11f77b85a94bdc9a436d",
        "ATT63152": "a46c3cb0a8769706e3c03828918e652fcee36b5ee10f7863b7fb9c19a892c1f2",
        "ATT30864": "c92565091f791f7f189f60df3bc10c2a2ea7902afbb91d2d296fb9fa40ce0302",
        "ATT00580": "bbe041961f45abdd4f9a54afcdf466ee8bf98434e2419ad765244b63096736fe",
        "ATT47502": "fdb1ffe8a5ae51e77b6677c8bbd2fdbc436a66afc038fb76fa4d97330e7f27dd",
        "ATT03825": "a947b0b8e88410eaf7041f1430a64efef8a2c7ebc2d6eacbe2d272b6642db172",
    }


def test_message_classes(deleted_pst: PFF) -> None:
    """Test that contacts and appointments have a class of their own."""
    contacts = [message for message in deleted_pst.folder("Contacts").messages() if isinstance(message, PSTContact)]
    assert {contact.display_name: contact.email_addresses for contact in contacts} == {
        "Alice": ["cars.in.sanantonio@gmail.com"],
        "Paul": ["cars.in.austin@gmail.com"],
        "steve": ["cars.in.dallas@gmail.com"],
        "Peter": ["cars.in.houston1@gmail.com"],
        "Tony": ["cars.in.elpaso@gmail.com"],
    }

    appointment = deleted_pst.get_message(0x200744)
    assert isinstance(appointment, PSTAppointment)
    assert appointment.subject == "Ladies @ Dock"
    assert appointment.start == datetime(2010, 3, 13, 6, 0, tzinfo=timezone.utc)
    assert appointment.end == datetime(2010, 3, 13, 6, 30, tzinfo=timezone.utc)
    assert appointment.location == "Established"
    assert not appointment.is_recurring

    # There is no class for distribution lists
    assert type(deleted_pst.get_message(0x2006C4)) is PSTMessage


def test_exchange_items(exchange_ost: PFF) -> None:
    """Test a recurring appointment, a task, a note and a journal entry."""
    # Most of these values are also in the tests of pst-extractor
    # https://github.com/epfromer/pst-extractor/tree/master/src/__tests__
    appointment = exchange_ost.get_message(0x201E64)
    assert isinstance(appointment, PSTAppointment)
    assert appointment.subject == "workout"
    assert appointment.start == datetime(2018, 3, 5, 17, 0, tzinfo=timezone.utc)
    assert appointment.end == datetime(2018, 3, 5, 18, 0, tzinfo=timezone.utc)
    assert appointment.is_recurring

    task = exchange_ost.get_message(0x2024A4)
    assert isinstance(task, PSTTask)
    assert task.subject == "fully loaded task"
    assert task.start == task.due == datetime(2018, 4, 1, tzinfo=timezone.utc)
    assert task.completed is None
    assert task.status == c_msg.TaskStatus.IN_PROGRESS
    assert task.owner == "Mountain Man"

    note = exchange_ost.get_message(0x2024E4)
    assert isinstance(note, PSTNote)
    assert note.subject == "a pretty yellow sticky note"
    assert note.color == c_msg.NoteColor.YELLOW

    entry = exchange_ost.get_message(0x202504)
    assert isinstance(entry, PSTJournal)
    assert entry.subject == "called Ed"
    assert entry.start == entry.end == datetime(2018, 3, 6, 21, 9, tzinfo=timezone.utc)
    assert entry.type == "Phone Call"


def test_properties(pst: PFF) -> None:
    """Test getting the properties of a message by their name or ID."""
    message = pst.get_message(0x200164)

    assert message.get("PidTagImportance") == message.get(0x0017) == message.get("0x0017") == 1
    assert message.get("PidTagImportance", raw=True) == b"\x01\x00\x00\x00"
    assert message.get("PidTagSearchKey") == bytes.fromhex("8b27b409c006f241b21b590dd1ff0eb2")

    # A numerical named property, one with a name, and one for which there is no canonical name
    assert message.get("PidLidInternetAccountName") == "Joe.Green@alias.utsa.edu"
    assert message.get("content-type").startswith(
        'multipart/mixed; boundary="----=_NextPart_000_0001_01C9A27A.9BBC2B80"'
    )
    assert message.get("{00062014-0000-0000-c000-000000000046}/0x8f01").startswith(b"P\x00O\x00P\x00:\x00/\x00/\x00")
    assert pst.property_names.named[0x8009] == (UUID("00062008-0000-0000-c000-000000000046"), 0x8514)

    properties = message.as_dict()
    assert len(properties) == 50
    assert properties["PidTagSubject"] == message.subject
    assert properties["PidTagInternetMessageId"] == "<000001c9a2a4$84923380$8db69a80$@utsa.edu>"
    assert properties["0x6604"] == 1620976

    # The message does not have these, but only the first one is the name of a property
    assert message.get("PidLidLocation") is None
    with pytest.raises(AttributeError, match="Unknown property: 'PidLidDoesNotExist'"):
        message.get("PidLidDoesNotExist")

    assert pst.store.get("PidTagDisplayName") == "Personal Folders"
