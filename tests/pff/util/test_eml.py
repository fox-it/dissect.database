from __future__ import annotations

from email import message_from_bytes
from email.policy import default
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from email.message import EmailMessage

    from dissect.database.pff import PFF
    from dissect.database.pff.messaging import PSTMessage


def export(message: PSTMessage) -> EmailMessage:
    return message_from_bytes(message.as_email().as_bytes(), policy=default)


def test_received_email(pst: PFF) -> None:
    """Test the export of an email that was received, which still has its original headers."""
    message = pst.get_message(0x200164)
    email = export(message)

    assert not email.defects
    # Only the headers that describe the structure of the original email are replaced
    assert email.keys() == [
        "Received",
        "From",
        "To",
        "Subject",
        "Date",
        "Message-ID",
        "X-Mailer",
        "Thread-Index",
        "MIME-Version",
        "Content-Type",
    ]
    assert [address.addr_spec for address in email["From"].addresses] == ["tylerjennings@alias.utsa.edu"]
    assert email["Date"].datetime == message.client_submit_time
    assert email["Message-ID"] == message.get("PidTagInternetMessageId")

    assert email.get_body(("plain",)).get_content().split() == message.body.split()
    assert email.get_body(("html",)).get_content().split() == message.html_body.split()

    (attachment,) = email.iter_attachments()
    assert attachment.get_filename() == "PutCC#.zip"
    assert attachment.get_content_type() == "application/x-zip-compressed"
    assert attachment.get_content() == next(message.attachments()).open().read()


def test_sent_email(deleted_pst: PFF) -> None:
    """Test the export of deleted emails that were sent, for which the headers have to be created."""
    email = export(deleted_pst.get_message(0x200544))
    assert email["From"] == "jack <stealin.your.cars@gmail.com>"
    assert email["To"] == "\"'cars.in.elpaso@gmail.com'\" <cars.in.elpaso@gmail.com>"
    assert email["Subject"] == "Pick Up Info"
    assert email["Date"] == "Thu, 11 Mar 2010 22:43:01 +0000"

    gone, available = email.iter_attachments()
    assert gone.get_filename() == "Jill.jpg"
    assert gone["Content-Description"] == "The data of this attachment is not available"
    assert gone.get_content() == b""
    assert available.get_filename() == "Carla.jpg"
    assert len(available.get_content()) == 138941

    # The recipients of this one are gone, except for their names
    email = export(deleted_pst.get_message(0x200764))
    assert [address.display_name for address in email["To"].addresses] == [
        "cars.in.austin@gmail.com",
        "cars.in.dallas@gmail.com",
        "cars.in.houston1@gmail.com",
        "cars.in.sanantonio@gmail.com",
        "Paso El",
    ]


def test_sent_email_exchange(exchange_ost: PFF) -> None:
    """Test the export of an email that was sent from Exchange, of which the author does not have an address."""
    message = exchange_ost.get_message(0x202124)
    assert message.get("PidTagSentRepresentingEmailAddress") is None

    # The author is also the sender, for which there is an address
    email = export(message)
    assert email["From"] == "Mountain Man <mtnman1965@outlook.com>"
    assert email["Sender"] is None


def test_inline_images(welcome_pst: PFF, exchange_ost: PFF) -> None:
    """Test the export of emails with images that are a part of the HTML body."""
    # These are referred to by their location
    email = export(welcome_pst.get_message(0x200024))
    assert [part.get_content_type() for part in email.walk()] == [
        "multipart/alternative",
        "text/plain",
        "multipart/related",
        "text/html",
        *["image/jpeg"] * 11,
    ]
    images = list(email.get_body(("related",)).iter_attachments())
    assert images[0]["Content-Location"] == "1.jpg"
    assert images[0]["Content-ID"] is None

    # This one is referred to by its content ID
    html, image = export(exchange_ost.get_message(0x2036A4)).iter_parts()
    assert image["Content-ID"] == "<ii_jehbbdkj0_162015898d31ee27>"
    assert 'src="cid:ii_jehbbdkj0_162015898d31ee27"' in html.get_content()


def test_embedded_message(pst: PFF) -> None:
    """Test the export of an email that has another email as attachment."""
    text, embedded = export(pst.get_message(0x200024)).iter_attachments()

    assert text.get_filename() == "details.txt"
    assert embedded.get_content_type() == "message/rfc822"
    assert embedded.get_content()["Subject"] == "hey"
    assert embedded.get_content()["To"] == '"blckeagls@hotmail.com" <blckeagls@hotmail.com>'
