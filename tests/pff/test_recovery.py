from __future__ import annotations

import pytest

from dissect.database.pff import PFF, MissingBlock


def test_deleted_messages(deleted_pst: PFF, backup_pst: PFF) -> None:
    """Test that deleted messages are recovered, and are the same as in a backup from before they were deleted."""
    originals = {message.get("PidTagSearchKey"): message for message in backup_pst.messages(deleted=False)}
    deleted = [message for message in deleted_pst.messages() if message.is_deleted]

    assert len(list(deleted_pst.messages(deleted=False))) == 8
    assert len(deleted) == 43

    # They were all in the same folder, which has them after the message that still exists
    messages = deleted_pst.folder("Deleted Items").messages()
    assert [message.is_deleted for message in messages] == [False] + [True] * 43

    available = {"html_body": 0, "transport_headers": 0, "recipients": 0, "attachments": 0}
    for message in deleted:
        original = originals[message.get("PidTagSearchKey")]
        assert not original.is_deleted
        for name in ("message_class", "subject", "sender_name", "sender_email_address", "client_submit_time"):
            assert getattr(message, name) == getattr(original, name)

        # The space of everything that is not stored in the message itself can already be used for something else
        for name in ("html_body", "transport_headers"):
            if (value := getattr(message, name)) is not None:
                assert value == getattr(original, name)
                available[name] += 1

        if recipients := [recipient.email_address for recipient in message.recipients()]:
            assert recipients == [recipient.email_address for recipient in original.recipients()]
            available["recipients"] += 1

        attachments = {attachment.name: attachment for attachment in original.attachments()}
        for attachment in message.attachments():
            if attachment.size is not None:
                assert attachment.open().read() == attachments[attachment.name].open().read()
                available["attachments"] += 1

    assert available == {"html_body": 30, "transport_headers": 12, "recipients": 13, "attachments": 4}


def test_deleted_folder(deleted_folder_pst: PFF) -> None:
    """Test that a deleted folder is recovered, from an archive in the ANSI format."""
    (folder,) = [folder for folder in deleted_folder_pst.folders() if folder.is_deleted]
    assert folder.name == "Reminders"
    assert folder.is_search_folder
    assert folder.parent.node is deleted_folder_pst.root().node
    assert deleted_folder_pst.folder("Reminders").node is folder.node


def test_deleted_messages_ost(exchange_ost: PFF) -> None:
    """Test that deleted messages are recovered from an OST file, which has larger pages and compressed blocks."""
    deleted = [message for message in exchange_ost.folder("Inbox").messages() if message.is_deleted]
    assert {message.subject: message.delivery_time.date().isoformat() for message in deleted} == {
        "Microsoft account security info was added": "2018-03-05",
        "Daily schedule on Tuesday, November 7, 2017": "2017-11-07",
        "Daily schedule on Monday, October 9, 2017": "2017-10-09",
        "Daily schedule on Monday, September 4, 2017": "2017-09-04",
        "Daily schedule on Friday, March 17, 2017": "2017-03-17",
    }


def test_versions(deleted_pst: PFF) -> None:
    """Test that the older versions of a message are recovered, which also shows in which folder it was before."""
    # This one still exists, the user moved it to the Deleted Items folder
    message = deleted_pst.get_message(0x200744)
    (version,) = message.versions()
    assert not message.is_deleted
    assert not version.is_deleted
    assert message.parent.name == "Deleted Items"
    assert version.parent.name == "Calendar"
    assert message.get("PidLidReminderSet") is False
    assert version.get("PidLidReminderSet") is True
    assert not list(version.versions())

    # This one does not exist anymore, not even in the Deleted Items folder
    message = deleted_pst.get_message(0x200464)
    (version,) = message.versions()
    assert message.is_deleted
    assert version.is_deleted
    assert message.parent.name == "Deleted Items"
    assert version.parent.name == "Inbox"

    # Only the data of this older version is left, it is recognized by its search key
    message = deleted_pst.get_message(0x2007C4)
    (version,) = message.versions()
    assert version.get("PidTagSearchKey") == message.get("PidTagSearchKey")
    assert version.subject == message.subject == "Re: Saturday Night"
    assert version.parent is None


def test_partial_message(deleted_pst: PFF) -> None:
    """Test a deleted message of which only a part of the data is left."""
    message = deleted_pst.get_message(0x200544)
    gone, available = message.attachments()

    assert message.is_partial
    assert message.subject == "Pick Up Info"

    assert gone.is_partial
    assert gone.name == "Jill.jpg"
    assert gone.size is None
    with pytest.raises(MissingBlock, match="Block 0x4e32 does not exist"):
        gone.open()

    assert not available.is_partial
    assert available.name == "Carla.jpg"
    assert available.size == 138941


def test_outdated_header(outdated_pst: PFF, caplog: pytest.LogCaptureFixture) -> None:
    """Test that a message is recovered if the header is outdated and refers to a page that is overwritten."""
    pst = PFF(outdated_pst.fh)
    assert "Root page of the BBT has BID 0x148 instead of 0x138" in caplog.text

    # These are the values that outlook-pst-rs returns after correcting the header
    (message,) = pst.messages()
    assert message.is_deleted
    assert message.parent.path == "Top of Personal Folders/folder"
    assert message.subject == "Task with attacment"
    assert message.body == "Test body of task with attacment"

    (attachment,) = message.attachments()
    assert attachment.name == "Test attachment name"
    assert attachment.open().read() == "Test attachment body".encode("utf-16-le")

    # The data of the items that still exist is found in the same way, but there is a node that refers to it
    assert not pst.recovery.loose
