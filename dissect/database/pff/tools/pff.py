from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

from dissect.database.pff import PFF

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.database.pff.messaging import PSTFolder, PSTMessage


def messages_by_folder(pst: PFF, *, deleted: bool = True) -> Iterator[tuple[PSTFolder | None, Iterator[PSTMessage]]]:
    """Yield all folders with the messages in it. Messages for which the folder is not known are last."""
    for folder in pst.folders(deleted=deleted):
        yield folder, folder.messages(deleted=deleted)

    yield None, (message for message in pst.messages(deleted=deleted) if message.parent is None)


def message_as_dict(message: PSTMessage) -> dict[str, Any]:
    """Return a message with everything in it, except for the data of attachments."""
    return {
        "is_deleted": message.is_deleted,
        "is_partial": message.is_partial,
        "properties": message.as_dict(),
        "recipients": [
            {"type": recipient.type.name, "name": recipient.name, "email_address": recipient.email_address}
            for recipient in message.recipients()
        ],
        "attachments": [
            {
                "name": attachment.name,
                "size": attachment.size,
                "mime_type": attachment.mime_type,
                "message": message_as_dict(attachment.embedded_message) if attachment.embedded_message else None,
            }
            for attachment in message.attachments()
        ],
    }


def export_path(message: PSTMessage, version: int = 0) -> Path:
    """Return the path to export a message to, relative to the directory of the export.

    Args:
        message: The message to export.
        version: The number of the older version, 0 for the message itself.
    """
    folder = message.parent.path if message.parent is not None else "Unknown folder"

    # The NID makes the name unique, but if only the data of a message is found it does not have one
    name = f"0x{message.node.nid or message.node.bid_data:x} {(message.subject or '')[:100].strip()}".strip()
    if version:
        name += f" (older version {version})"
    if message.is_deleted:
        name += " (deleted)"

    return Path(*map(_safe_name, folder.split("/")), f"{_safe_name(name)}.eml")


def _safe_name(name: str) -> str:
    """Return a name that can be used for a file or directory, and that never refers to another directory."""
    return re.sub(r'[\x00-\x1f\x7f<>:"/\\|?*]', "_", name).strip(" .") or "_"


def main() -> None:
    parser = argparse.ArgumentParser(description="dissect.database.pff Outlook PST and OST parser")
    parser.add_argument("input", help="PST or OST file to read")
    parser.add_argument("-f", "--folder", metavar="FOLDER", help="show only messages in FOLDER (a name or path)")
    parser.add_argument(
        "-e", "--eml", metavar="DIRECTORY", type=Path, help="also write messages to EML files in DIRECTORY"
    )
    parser.add_argument("-j", "--json", action="store_true", default=False, help="output in JSON format")
    parser.add_argument("--versions", action="store_true", default=False, help="include older versions of messages")
    parser.add_argument("--no-deleted", action="store_true", default=False, help="exclude messages that are deleted")
    args = parser.parse_args()

    with Path(args.input).open("rb") as fh:
        pst = PFF(fh)
        deleted = not args.no_deleted

        if args.folder is None:
            folders = messages_by_folder(pst, deleted=deleted)
        elif (folder := pst.folder(args.folder)) is not None:
            folders = [(folder, folder.messages(deleted=deleted))]
        else:
            parser.error(f"folder not found: {args.folder}")

        for folder, messages in folders:
            if not args.json:
                print(folder or "Unknown folder")

            for message in messages:
                for i, version in enumerate((message, *(message.versions() if args.versions else ()))):
                    if args.json:
                        path = version.parent.path if version.parent is not None else None
                        print(json.dumps({"folder": path, **message_as_dict(version)}, default=str))
                    elif i == 0:
                        print(f"  {version}")
                    else:
                        print(f"    older version {i}: {version} in {version.parent}")

                    if args.eml is not None:
                        path = args.eml / export_path(version, i)
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(version.as_email().as_bytes())


if __name__ == "__main__":
    main()
