from __future__ import annotations

import logging
import mimetypes
import re
from email.header import Header
from email.headerregistry import Address
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import format_datetime, formataddr
from itertools import groupby
from typing import TYPE_CHECKING

from dissect.database.pff.c_msg import c_msg
from dissect.database.pff.exception import InvalidDatabase

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from dissect.database.pff.ltp import PropertyValue
    from dissect.database.pff.messaging import PSTAttachment, PSTMessage

log = logging.getLogger(__name__)


# Headers are added in the way that they have to be written, including the wrapping of long lines
POLICY = SMTP.clone(refold_source="none")


def to_email(message: PSTMessage) -> EmailMessage:
    """Convert a message to a standard email message.

    The original email itself is not in an archive, only its parts are. A message that was received over the internet
    does have its original headers, any other header is created from the properties of the message.

    Args:
        message: The message to convert.
    """
    email = EmailMessage(policy=POLICY)

    for name, value in _original_headers(message.transport_headers or ""):
        email.set_raw(name, value)

    for name, value in _created_headers(message):
        if value and name not in email:
            email.set_raw(name, value)

    _add_body(email, message)
    _add_attachments(email, message)

    return email


def _original_headers(headers: str) -> Iterator[tuple[str, str]]:
    """Yield all original headers, except for those that describe the structure of the original email."""
    # There can also be a part of the original body after the headers
    headers, *_ = re.split(r"\r\n\r\n|\r\r|\n\n", headers.lstrip("\r\n"), maxsplit=1)

    # Lines that start with whitespace belong to the line before it
    for line in re.split(r"(?:\r\n|\r|\n)(?![ \t])", headers):
        name, _, value = line.partition(":")
        if re.fullmatch(r"[!-9;-~]+", name) and not name.lower().startswith(("content-", "mime-version")):
            # Python also sees these as the end of a line
            value = re.sub(r"[\x0b\x0c\x1c-\x1e]", " ", value).strip()
            yield name, value if value.isascii() else _encode_words(value)


def _created_headers(message: PSTMessage) -> Iterator[tuple[str, str]]:
    """Yield all headers that can be created from the properties of a message."""
    sender = _address(message.sender_name, message.sender_email_address)
    author = _address(
        message.get("PidTagSentRepresentingName"),
        message.get("PidTagSentRepresentingSmtpAddress") or message.get("PidTagSentRepresentingEmailAddress"),
    )
    entry_id = message.get("PidTagSentRepresentingEntryId")
    if not author or (entry_id and entry_id == message.get("PidTagSenderEntryId")):
        # The sender is also the author, of which the address can be missing or in another format
        author = sender

    yield "From", author
    if author != sender:
        # Someone else sent the message on behalf of the author
        yield "Sender", sender

    recipients = list(message.recipients())
    for header, type, property_name in (
        ("To", c_msg.RecipientType.TO, "PidTagDisplayTo"),
        ("Cc", c_msg.RecipientType.CC, "PidTagDisplayCc"),
        ("Bcc", c_msg.RecipientType.BCC, "PidTagDisplayBcc"),
    ):
        if recipients:
            addresses = [_address(r.name, r.email_address) for r in recipients if r.type == type]
        else:
            # If the recipients are gone, there still is a list of their names
            addresses = [_address(name, None) for name in _single_line(message.get(property_name)).split(";")]
        yield header, ",\n ".join(filter(None, addresses))

    yield "Subject", _encode(_single_line(message.subject))
    yield "Date", format_datetime(message.date) if message.date else ""
    yield "Message-ID", _encode(_single_line(message.get("PidTagInternetMessageId")))
    yield "In-Reply-To", _encode(_single_line(message.get("PidTagInReplyToId")))
    yield "References", _encode(_single_line(message.get("PidTagInternetReferences")))


def _single_line(value: PropertyValue) -> str:
    """Return text without line endings, as these are not allowed in a header. This is empty for everything else."""
    return " ".join(value.splitlines()).strip() if isinstance(value, str) else ""


def _encode(value: str) -> str:
    """Encode a value for in a header if it is not ASCII."""
    return value if value.isascii() else Header(value, "utf-8").encode()


def _encode_words(value: str) -> str:
    """Encode only the words in a header that are not ASCII, so that the addresses in it are still readable."""
    header = Header()
    for is_ascii, words in groupby(value.split(), key=str.isascii):
        header.append(" ".join(words), "us-ascii" if is_ascii else "utf-8")
    return header.encode()


def _address(name: str | None, email_address: str | None) -> str:
    """Return a name and email address for in a header, which is empty if there is neither."""
    name = _single_line(name)
    username, at, domain = _single_line(email_address).rpartition("@")
    if not at:
        # An address within an Exchange organization
        username, domain = domain, ""

    if not name and not username:
        return ""

    # This adds quotes if there are special characters in the address
    address = Address(username=username, domain=domain).addr_spec if username else ""
    if not address.isascii():
        return _encode(f"{name} <{address}>".strip())
    return formataddr((name, address))


def _add_body(email: EmailMessage, message: PSTMessage) -> None:
    """Add all available formats of the body, with the one that has the most formatting last."""
    if (body := message.body) or not (message.html_body or message.rtf_body):
        email.set_content(body or "")

    if html_body := message.html_body:
        _add_alternative(email, html_body, subtype="html")
    elif rtf_body := message.rtf_body:
        _add_alternative(email, rtf_body, maintype="application", subtype="rtf")


def _add_alternative(email: EmailMessage, content: str | bytes, **kwargs) -> None:
    if email.is_multipart() or "Content-Type" in email:
        email.add_alternative(content, **kwargs)
    else:
        email.set_content(content, **kwargs)


def _add_attachments(email: EmailMessage, message: PSTMessage) -> None:
    """Add all attachments. Those that are a part of the HTML body, such as images, are added to the body."""
    html = email.get_body(("html",))
    html_body = message.html_body or ""

    inline, regular = [], []
    for attachment in message.attachments():
        cid = attachment.content_id
        is_inline = c_msg.AttachFlags.RENDERED_IN_BODY in attachment.flags or (cid and f"cid:{cid}" in html_body)
        (inline if is_inline and html is not None else regular).append(attachment)

    # The body has to be complete before there can be other attachments
    for attachment in inline:
        _add_attachment(html.add_related, attachment, "inline")
    for attachment in regular:
        _add_attachment(email.add_attachment, attachment, "attachment")


def _add_attachment(add: Callable[..., None], attachment: PSTAttachment, disposition: str) -> None:
    name = _single_line(attachment.name)

    if (embedded_message := attachment.embedded_message) is not None:
        add(embedded_message.as_email(), filename=f"{name}.eml")
        return

    headers = []
    if location := _single_line(attachment.get("PidTagAttachContentLocation")):
        headers.append(f"Content-Location: {location}")

    try:
        data = attachment.open().read()
    except (InvalidDatabase, ValueError) as e:
        log.warning("Data of attachment %r is not available: %s", name, e)
        headers.append("Content-Description: The data of this attachment is not available")
        data = b""

    maintype, _, subtype = _mime_type(attachment.mime_type, name).partition("/")
    cid = _single_line(attachment.content_id)
    add(
        data,
        maintype=maintype,
        subtype=subtype,
        disposition=disposition,
        filename=name or None,
        cid=f"<{cid}>" if cid else None,
        headers=headers or None,
    )


def _mime_type(mime_type: str | None, name: str) -> str:
    """Return a valid MIME type for an attachment, based on its name if there is none."""
    mime_type = mime_type or mimetypes.guess_type(name)[0] or ""

    # The data of emails would become a part of the email itself
    if not re.fullmatch(r"[\w.+-]+/[\w.+-]+", mime_type) or mime_type.lower().startswith(("message/", "multipart/")):
        return "application/octet-stream"
    return mime_type
