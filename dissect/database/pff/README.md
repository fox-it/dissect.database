# Microsoft Outlook Personal Folder Files (PFF)

A reader in pure Python for the archives of Microsoft Outlook: PST files (exports and archives) and OST files (the local
copy of a mailbox). It reads all variants of the format, from Outlook 97 up to and including the OST files of Outlook
2013 and later.

This is made for forensic use. Messages, folders and older versions of these that do not exist anymore are recovered
from the unused space in the file, and are returned together with what does exist.

This document describes the file format, how this implementation reads it, and where real archives are different from
the specification. Numbers such as _2.2.2.6_ are sections of the specification, [MS-PST][ms-pst].

- [Usage](#usage)
- [Overview](#overview)
- [File format](#file-format)
- [Node database (NDB)](#node-database-ndb)
- [Lists, tables and properties (LTP)](#lists-tables-and-properties-ltp)
- [Messaging](#messaging)
- [Recovery of deleted items](#recovery-of-deleted-items)
- [Damaged archives](#damaged-archives)
- [Differences from the specification](#differences-from-the-specification)
- [What is verified](#what-is-verified)
- [Performance](#performance)
- [References](#references)

## Usage

```python
from pathlib import Path

from dissect.database.pff import PFF

pst = PFF(Path("archive.pst"))

# Everything, including what is recovered. Use deleted=False for only what still exists.
for message in pst.messages():
    print(message.date, message.sender_email_address, message.subject, message.is_deleted)

# One folder, by name or path
inbox = pst.folder("Inbox")
for message in inbox.messages():
    for attachment in message.attachments():
        print(attachment.name, attachment.size, attachment.open().read(16))

    # Older versions of the same message, from new to old
    for old in message.versions():
        print(old.parent.name, old.subject)

    # Any property, by its name in the specification, its ID or the name that the archive has for it
    message.get("PidTagInternetMessageId")
    message.get(0x0037)
    message.get("x-originating-ip")
    message.as_dict()

    # A standard email, with the original headers if the archive has these
    Path("message.eml").write_bytes(message.as_email().as_bytes())

# Hidden items such as views, rules and settings
for message in pst.associated():
    print(message.message_class, message.parent)
```

The same is available on the command line:

```console
$ dissect-pff archive.pst                       # list all folders and messages
$ dissect-pff archive.pst -f Inbox --versions   # one folder, with the older versions of messages
$ dissect-pff archive.pst --eml output/         # also write every message to an EML file
$ dissect-pff archive.pst --json --no-deleted   # all properties, but only of messages that still exist
```

## Overview

### Introduction

A PST or OST file is a complete mailbox in one file: folders, emails, attachments, contacts, appointments and settings.
Both have the same format, the Personal Folder File (PFF). A PST file has mail that is only kept locally, such as an
archive or an export. An OST file is the local copy of a mailbox on a server.

Do not expect a list of emails in it. It is easier to think of a small file system, in which every folder and every
message is a "file" with a number instead of a name. What is in such a "file" is not text, but a list of properties.

**Objects and properties.** Folders, messages, recipients and attachments are _objects_, and an object is no more than a
list of properties. A property has an ID, a type and a value. For example, the subject of an email is property `0x0037`,
and its type says that the value is UTF-16 text. Contacts and appointments are messages too, only with other properties.
This model comes from MAPI, the programming interface of Outlook. The file has the numbers, names such as
`PidTagSubject` are from the documentation. The original email is not in the file: Outlook takes it apart into
properties when it arrives.

**Nodes and blocks.** The "files" are called _nodes_, and the rest of the format is there to find and read them. If you
know file systems, most of it will look familiar:

| In a PFF              | What it is                                                          | Compare with          |
| --------------------- | ------------------------------------------------------------------- | --------------------- |
| Node                  | Container for one object, such as a message.<br>Has an ID (NID)     | Inode, MFT record     |
| Subnode               | Node inside another node, such as an attachment of a message        | Alternate data stream |
| Block                 | Data of up to 8 KB, or 64 KB in newer OST files.<br>Has an ID (BID) | Cluster, extent       |
| Node BTree (NBT)      | Index to go from a NID to the BIDs of its data and subnodes         | MFT, inode table      |
| Block BTree (BBT)     | Index to go from a BID to an offset in the file                     | Run list              |
| Heap                  | Divides the data of a node into small allocations                   | Heap of a process     |
| Property Context (PC) | All properties of one object.<br>Stored in a heap                   | Dictionary            |
| Table Context (TC)    | Rows with the same columns, such as recipients.<br>Stored in a heap | Table in a database   |

The ID of a node stays the same when its data changes. A node also has the NID of its parent: for a message, that is the
folder that it is in. Unlike an alternate data stream, a subnode can have subnodes itself. Blocks can be anywhere in the
file.

So an object is always read in the same way: look up its NID in the NBT, look up the BID in the BBT, read the block at
that offset, and get the properties from the heap in that block.

This is what an email in one of the test archives consists of. Small values are in the node of the message itself, large
ones such as the bodies have their own subnode.

```text
node 0x200024           subject, sender, dates and other properties (parent: 0x8082, the Inbox)
├─ subnode 0x671        table of attachments
├─ subnode 0x692        table of recipients
├─ subnode 0x8025       attachment: name, size and other properties
│  └─ subnode 0x803f    contents of the attachment, 1.jpg
├─ ...                  10 more attachments
├─ subnode 0x819f       HTML body
└─ subnode 0x81bf       text body
```

**For an investigation** this has some consequences:

- **Old data stays behind.** Blocks are never changed in place. A change is written to a new block with a new BID, the
  indexes get new pages, and the old ones are only marked as free. Deleted messages and older versions can be
  [recovered](#recovery-of-deleted-items) until that space is used again.
- **A deleted message can be partly gone**, because its properties, bodies and attachments are in different blocks.
- **Deleted Items is a folder like any other.** Messages in it still exist. Their node disappears from the NBT when they
  are removed from that folder.
- **Text is not readable in the raw file.** In most PST files every byte of the data is replaced by another one, using a
  fixed table. There is no key, so this is not encryption, but `strings` finds nothing useful. To search for a word in
  the raw file, encode it in the same way first: `crypt_permute_encode("word".encode("utf-16-le"))`. A zero byte becomes
  `0x41`, which is why you see so many `A`s in a hex editor. OST files of Outlook 2013 and later have compressed blocks
  instead.

### Layers

An archive has three layers, which are built on top of each other: the node database (NDB), lists, tables and properties
(LTP), and messaging. The modules follow the same layers.

```mermaid
flowchart TD
    subgraph messaging["Messaging: messaging.py, property.py"]
        objects["PSTFolder, PSTMessage, PSTAttachment, PSTRecipient"]
        names["PropertyNames"]
    end
    subgraph ltp["LTP: ltp.py"]
        PC["PropertyContext"]
        TC["TableContext"]
        BTH["BTH"]
        Heap["Heap"]
    end
    subgraph ndb["NDB: ndb.py, encoding.py"]
        Node["Node"]
        DataTree["DataTree"]
        Block["Block"]
        BTPage["BTPage"]
        Recovery["Recovery"]
    end

    PFF["PFF: pff.py"] --> objects
    PFF --> Recovery
    objects --> PC
    objects --> names
    objects -->|recipients| TC
    names --> PC
    PC --> BTH
    TC --> BTH
    BTH --> Heap
    Heap --> DataTree
    PC -->|large values| Node
    Node --> DataTree
    DataTree --> Block
    Block --> BTPage
    Recovery --> BTPage
    Recovery --> Block
```

| Layer     | What it adds                                  | Module                          | Structures | Section |
| --------- | --------------------------------------------- | ------------------------------- | ---------- | ------- |
| NDB       | Nodes: data of any size with an ID            | [ndb.py]<br>[encoding.py]       | [c_ndb.py] | [2.2]   |
| LTP       | Properties and tables in the data of a node   | [ltp.py]                        | [c_ltp.py] | [2.3]   |
| Messaging | Folders, messages, recipients and attachments | [messaging.py]<br>[property.py] | [c_msg.py] | [2.4]   |

## File format

### Variants

The version in the header (`wVer`, [2.2.2.6]) determines the variant. The variants differ in the size of IDs, offsets,
pages and blocks, but not in how they work. All differences are in the `Format` tuples in [ndb.py](ndb.py).

|                                   | ANSI               | Unicode                | Unicode 4K                   |
| --------------------------------- | ------------------ | ---------------------- | ---------------------------- |
| Used by                           | Outlook 97 to 2002 | Outlook 2003 and later | Outlook 2013 and later (OST) |
| `wVer`                            | 14, 15             | 21, 23                 | 36                           |
| BID and file offset               | 4 bytes            | 8 bytes                | 8 bytes                      |
| Page, of which trailer            | 512, 12            | 512, 16                | 4096, 24                     |
| Space for entries in a BTree page | 496                | 488                    | 4056                         |
| Largest block, of which trailer   | 8192, 12           | 8192, 16               | 65536, 24                    |
| Alignment of blocks               | 64                 | 64                     | 512                          |
| Compressed blocks                 | no                 | no                     | yes, zlib                    |
| HID bits for allocation, block    | 11, 16             | 11, 16                 | 14, 13                       |
| Text                              | 8-bit code page    | UTF-16                 | UTF-16                       |

The 4K variant is not in the specification. What is known about it comes from the [documentation of libpff][libpff-doc]
and three OST files.

Nearly all archives have version 14, 23 or 36. The other ones are rare:

| `wVer` | Where it comes from                                                                                  |
| ------ | ---------------------------------------------------------------------------------------------------- |
| 15     | Last ANSI version ([PST SDK of Microsoft][pst-sdk]).<br>No difference with 14 ([libpst][libpst-doc]) |
| 21     | Files made by Visual Recovery, a recovery tool ([libpst][libpst-doc], [libpff][libpff-doc])          |
| 37     | Outlook with Windows Information Protection.<br>Only encrypted if `bCryptMethod` is `EDPCRYPTED`     |

Every version from 23 is Unicode according to the specification, so 37 and all versions that are not in these tables are
read as well. This gives a warning in the log, because there was no such file to test with. The version does not tell
how large the pages are, so that is determined with the root page of the NBT: if its first 512 bytes do not end with a
page trailer, it is the 4K variant. libpff reads all versions from 36 with pages of 4 KB instead.

### Layout

| Part             | ANSI, Unicode    | 4K               | Contents                                                    |
| ---------------- | ---------------- | ---------------- | ----------------------------------------------------------- |
| Header           | `0x0`            | `0x0`            | Version, encoding, offsets of both root pages               |
| Density list     | `0x4200`         | `0x21000`        | Only needed to write, not used here                         |
| Allocation maps  | from `0x4400`    | from `0x22000`   | At a fixed interval.<br>Only needed to write, not used here |
| Pages and blocks | between the maps | between the maps | Everything else, in any order.<br>Both in use and old data  |

### Identifiers

```text
NID (node)     31                                      5 4         0
4 bytes       ┌─────────────────────────────────────────┬──────────┐
              │ index                                   │ type     │
              └─────────────────────────────────────────┴──────────┘

BID (block)    31 or 63                                 2   1    0
4 or 8 bytes  ┌──────────────────────────────────────────┬────┬────┐
              │ counter                                  │ i  │ r  │
              └──────────────────────────────────────────┴────┴────┘

HID (heap)     31                  16 15               5 4         0
4 bytes       ┌──────────────────────┬──────────────────┬──────────┐
              │ block in the heap    │ allocation       │ 0        │
              └──────────────────────┴──────────────────┴──────────┘
```

- **NID**: the type is for example `0x02` for a folder, `0x04` for a message and `0x05` for an attachment (`NIDType`).
- **BID**: `i` is set for internal blocks, which refer to other blocks. `r` is reserved and has to be ignored.
- **HID**: the index of an allocation starts at 1. In the 4K variant the block is 13 bits and the allocation 14 bits.
- **HNID**: a HID if the lower 5 bits are 0, and otherwise the NID of a subnode.

See [2.2.2.1], [2.2.2.2], [2.3.1.1] and [2.3.3.2].

## Node database (NDB)

A node ([2.2.1.1]) has an ID (NID), data, optionally subnodes, and the NID of its parent. Two BTrees are needed to get
from a NID to data: the Node BTree (NBT) has the BIDs of the data and subnodes, and the Block BTree (BBT) has the offset
of every block.

```mermaid
flowchart LR
    header["Header"] -->|BREFNBT| nbt["NBT pages"]
    header -->|BREFBBT| bbt["BBT pages"]
    nid(["NID"]) --> nbt
    nbt --> entry["NBTENTRY<br/>bidData, bidSub, nidParent"]
    entry -->|BID| bbt
    bbt --> bbtentry["BBTENTRY<br/>offset, size"]
    bbtentry --> block["Block"]
```

### Pages and blocks

Both a page ([2.2.2.7]) and a block ([2.2.2.8]) end with a trailer that has the BID, a CRC and a signature. The
signature is calculated from the offset and the BID, so a trailer shows whether something is a valid block at exactly
this place. That is what makes recovery possible.

```text
BTree page   ┌──────────────────────────────┬──────┬─────────┬───────┬────────┬───────────────────┐
             │ entries                      │ cEnt │ cEntMax │ cbEnt │ cLevel │ trailer           │
             └──────────────────────────────┴──────┴─────────┴───────┴────────┴───────────────────┘

Block        ┌──────────────────────────────┬─────────┬───────────────────────────────────────────┐
             │ data                         │ padding │ trailer                                   │
             └──────────────────────────────┴─────────┴───────────────────────────────────────────┘
```

- **BTree page**: with `cLevel` 0 the entries are `NBTENTRY` or `BBTENTRY`. On higher levels they are `BTENTRY`, with
  the first key and the offset of a page below it.
- **Block**: the size of the data is in the BBT. The trailer is at the end of the space of the block, which is a
  multiple of 64 or 512 bytes.

The data of a block is decoded in this order (`Block.data`). The CRC is of the data as it is in the file.

```mermaid
flowchart LR
    file["Data in the file"] --> zlib["Decompress<br/>only 4K, if cb is not cbInflated"]
    zlib --> decode["Decode<br/>only data blocks, see bCryptMethod"]
    decode --> data["Data"]
```

`bCryptMethod` is the encoding ([2.2.2.8.3.1.1]). `PERMUTE` replaces every byte using a table, `CYCLIC` also uses the
position and the lower 32 bits of the BID. Neither has a secret key, and the password of an archive is not used either,
so this is not encryption. The exception is `EDPCRYPTED` (Windows Information Protection), which is not supported.

### Data larger than one block

If the BID of the data is internal, the block has a list of other blocks ([2.2.2.8.3.2]). `DataTree` presents the blocks
as one stream.

```text
                 ┌─ XBLOCK (level 1) ─┬─ data block
XXBLOCK ─────────┤                    ├─ data block
(level 2)        │                    └─ ...
                 └─ XBLOCK (level 1) ─── ...
```

One `XBLOCK` is enough for 8.3 MB in the Unicode variant, 16.7 MB in the ANSI variant and 536 MB in the 4K variant.

Subnodes ([2.2.2.8.3.3]) are a BTree with one or two levels: an `SLBLOCK` has the NID and BIDs of every subnode, and an
`SIBLOCK` refers to more than one `SLBLOCK`. A subnode can have subnodes too.

## Lists, tables and properties (LTP)

### Heap

The data of most nodes is a heap ([2.3.1]), which divides it into small allocations. Every block has its own map with
the offsets of its allocations.

```text
First block  ┌───────┬──────────────┬──────────────┬─────┬──────┬──────────────────────────────┐
             │ HNHDR │ allocation 1 │ allocation 2 │ ... │ free │ HNPAGEMAP: rgibAlloc offsets │
             └───────┴──────────────┴──────────────┴─────┴──────┴──────────────────────────────┘
               │ bClientSig: what the heap is used for (0xBC properties, 0x7C table)
               └ hidUserRoot: the allocation to start with

Others       ┌───────────┬──────────────┬─────┬──────┬──────────────────────────────┐
             │ HNPAGEHDR │ allocation 1 │ ... │ free │ HNPAGEMAP                    │
             └───────────┴──────────────┴─────┴──────┴──────────────────────────────┘
```

A BTree-on-Heap ([2.3.2]) is a list of records that is sorted by key, stored in the allocations of a heap. `BTH` reads
all records in one go, because all properties of an object are needed to know which ones it has.

### Property Context

A Property Context ([2.3.3]) has the properties of one object. It is a BTree-on-Heap with records of 8 bytes: the ID,
the type, and 4 bytes that are either the value itself or tell where the value is.

```mermaid
flowchart LR
    record["PC record: wPropId, wPropType, dwValueHnid"] --> fits(["Fixed size of <br/>at most 4 bytes?"])
    fits -->|yes| inline["The value is in the record"]
    fits -->|no| object(["PtypObject?"])
    object -->|yes| nid["HID of a NID and size"]
    nid --> subnode
    object -->|no| hnid(["Lower 5 bits of the HNID"])
    hnid -->|0| allocation["Allocation in the heap"]
    hnid -->|not 0| subnode["Data of a subnode"]
```

### Table Context

A Table Context ([2.3.4]) is a table in which every row has the same columns. In a row, values of up to 8 bytes are
stored in the row itself. This implementation only uses tables for recipients, as these exist nowhere else. A folder
also has tables with its folders and messages ([2.4.4.4.2], [2.4.4.5.2]), but these repeat properties of the objects and
are [not used](#differences-from-the-specification).

## Messaging

### Where everything is

| NID                               | What                                     | Class                           |
| --------------------------------- | ---------------------------------------- | ------------------------------- |
| `0x21`                            | Message store, properties of the archive | `PFF.store`                     |
| `0x61`                            | Name-to-ID map, names of properties      | `PropertyNames`                 |
| `0x122`                           | Root folder                              | `PFF.root()`                    |
| type `0x02`, `0x03`               | Folder and search folder                 | `PSTFolder`                     |
| type `0x04`, `0x08`               | Message and hidden (associated) message  | `PSTMessage` and its subclasses |
| type `0x05`, subnode of a message | Attachment                               | `PSTAttachment`                 |
| `0x692`, subnode of a message     | Table of recipients                      | `PSTRecipient`                  |

What is in a folder follows from the parent in the entries of the Node BTree ([2.2.2.7.7.4.1]). An embedded message is a
subnode of an attachment and works like any other message.

```mermaid
classDiagram
    PSTObject <|-- PSTFolder
    PSTObject <|-- PSTMessage
    PSTObject <|-- PSTRecipient
    PSTObject <|-- PSTAttachment
    PSTMessage <|-- PSTAppointment
    PSTMessage <|-- PSTContact
    PSTMessage <|-- PSTTask
    PSTMessage <|-- PSTNote
    PSTMessage <|-- PSTJournal
    PSTFolder o-- PSTFolder : folders()
    PSTFolder o-- PSTMessage : messages(), associated()
    PSTMessage *-- PSTRecipient : recipients()
    PSTMessage *-- PSTAttachment : attachments()
    PSTAttachment *-- PSTMessage : embedded_message
    class PSTObject {
        properties
        parent
        is_deleted
        is_partial
        get(name)
        as_dict()
        versions()
    }
```

The class of a message is chosen by its message class (`PidTagMessageClass`), including everything below it:
`PSTContact` is also used for `IPM.Contact.Company`. Unknown message classes are a `PSTMessage`.

### Properties

A property with an ID below `0x8000` means the same in every archive. All others are _named properties_: they are
identified by a property set (a GUID) with a number or a name, and every archive has its own map from there to an ID
([2.4.7]). [property.py](property.py) has the names of both kinds, from [MS-OXPROPS][ms-oxprops].

`as_dict()` uses the most specific name that is known:

| Name                                             | When                                                          |
| ------------------------------------------------ | ------------------------------------------------------------- |
| `PidTagSubject`<br>`PidLidAppointmentStartWhole` | The property is in the specification                          |
| `x-originating-ip`                               | Named property with its own name                              |
| `{00062008-0000-0000-c000-000000000046}/0x8530`  | Named property with a number that is not in the specification |
| `0x6619`                                         | No name is known, or more than one for this ID and type       |

### Text and bodies

- 8-bit text is decoded with `PidTagMessageCodepage` of the message. Without it, which is common in ANSI archives, the
  `code_page` argument of `PFF` is used. Its default is 1252, so set it if an ANSI archive is not in a Western language.
- The HTML body is bytes in every variant, encoded in `PidTagInternetCodepage`.
- The RTF body is compressed ([MS-OXRTFCP][ms-oxrtfcp]). It is not converted, also if it contains HTML.
- `as_email()` uses the original headers if there are any, and otherwise creates them from properties. It is not the
  original email: that is not in an archive, so signatures such as DKIM can not be verified.

## Recovery of deleted items

Outlook never changes a page or block in place ([2.6.1.3.1]). A change to a message is a new block, a new entry in a new
BTree page, and so on up to the root page. The old ones are only marked as free, and stay intact until the space is used
again.

```mermaid
flowchart TD
    unused["All space that is not<br/>used by the current<br/>BTrees and blocks"]
    unused --> pages["Old leaf pages of the NBT<br/>type, signature and CRC are valid"]
    unused --> blocks["Old blocks<br/>signature and CRC are valid"]
    pages --> states["States of nodes, newest page first"]
    blocks --> data(["Does the data<br/>still exist?"])
    states --> data
    data -->|"yes, NID does not exist anymore"| deleted["Deleted item"]
    data -->|"yes, NID still exists"| version["Older version"]
    blocks --> loose["Data to which nothing refers"]
    loose --> key(["Is PidTagSearchKey equal<br/>to that of a known message?"])
    key -->|yes| version
    key -->|no| unknown["Deleted item, folder is not known"]
```

A BID is never used for a second time. So if an old page refers to a BID and a valid block with that BID is found, that
is the data the node had at that time.

- `is_deleted` is only set for items that do not exist anymore. Items in the Deleted Items folder do still exist.
- `is_partial` is set if a part is gone, such as the body or an attachment. Whatever is left can still be read.
- A deleted message is listed in the folder that it was in last. That can be a deleted folder.
- Recovery goes through all unused space once, at about 1 ms per MB. It starts when it is needed for the first time, so
  not with `deleted=False` in an archive without damage.

**How well this works** can be measured, because two of the test archives are of the same mailbox: one is a backup from
before messages were deleted. All 43 deleted messages are also in the backup, and their parts compare as follows. What
is not equal is gone. Nothing was recovered with a different value.

| Part                             | Equal to the backup                                                   |
| -------------------------------- | --------------------------------------------------------------------- |
| Class, subject, sender and dates | 43 of 43                                                              |
| HTML body                        | 30 of 41                                                              |
| Recipients                       | 13 of 43.<br>The message itself still has the names of all recipients |
| Internet headers                 | 12 of 25                                                              |
| Attachments                      | 4 of 15                                                               |

## Damaged archives

A damaged archive is read as far as possible:

- `InvalidDatabase` is raised if the archive itself can not be opened: the header is damaged, or it does not refer to a
  page of each BTree.
- The header can be older than the rest of the file. The space of a root page can then already have another page, with
  another BID than the one in the header. That page is still used, with a warning in the log, but items can be missing
  or marked as deleted.
- Damaged pages and objects are skipped with a warning in the log. Older versions take their place if there are any.
- A page with a wrong CRC is used as far as possible. Its space is also searched for old pages and blocks, as it can be
  overwritten.
- `get()` returns `None` for a value that can not be read, and logs it. The level is debug instead of warning for
  recovered items, for which this is normal. A date that is out of range is also `None`, but is not logged.
- `node.open()`, `properties.raw()` and `attachment.open()` do raise an exception.
- The CRC of a block that is in use is not checked, `Block.is_valid()` can do this.

## Differences from the specification

### In the format

| Subject                      | Specification             | What we found                                             |
| ---------------------------- | ------------------------- | --------------------------------------------------------- |
| OST files                    | Not mentioned             | The same format as PST files                              |
| `wMagicClient` of OST files  | `SM` ([2.2.2.6])          | `SO`                                                      |
| `wVerClient` of OST files    | 19 ([2.2.2.6])            | 12                                                        |
| 4K variant (`wVer` 36)       | Not mentioned             | See [below](#the-4k-variant)                              |
| `wVer` 21                    | Unicode is 23 or higher   | Unicode too, according to libpst and libpff               |
| `wVer` above 23, except 36   | Unicode                   | Size of pages is uncertain, see [variants](#variants)     |
| Root folder                  | Only in a [sample][3.12]  | Is its own parent, so walking up needs a check            |
| Blocks with rows of a table  | 8192 bytes ([2.3.4.4])    | Any size.<br>Only skip an incomplete row at the end       |
| Prefix of the subject        | See [2.5.3.1.1.1]         | Only in `PidTagSubject`.<br>`0x01` and length are removed |
| Property with zero values    | Not described             | No data at all, not even the number of values             |
| Code pages 20127, 28591      | -                         | Windows-1252 in practice, not ASCII and Latin-1           |
| 8-bit text in code page 1200 | -                         | UTF-8, not UTF-16.<br>Seen by libpff in files of ExMerge  |
| Start and due date of a task | Local time ([MS-OXOTASK]) | Year 4501 if there is no date.<br>Returned as `None`      |

### In this implementation

| Subject                  | Specification                   | This implementation                                     |
| ------------------------ | ------------------------------- | ------------------------------------------------------- |
| Contents of folders      | Hierarchy and contents tables   | Parent in the NBT.<br>Recovered nodes have no tables    |
| Attachments              | Attachment table                | Subnodes with the type of an attachment                 |
| Free space               | Allocation maps                 | What no BTree refers to.<br>Maps may be old or damaged  |
| Password                 | Has to be asked for ([2.4.3.3]) | Only a CRC-32 in `PidTagPstPassword`, not enforced      |
| CRC and signature        | Have to be correct              | Only checked for recovery, not for data in use          |
| Search folders           | Have a table with results       | Listed without messages.<br>These are in other folders  |
| Length of property names | No limit                        | 510 characters, to limit memory use.<br>Found: up to 68 |

### The 4K variant

Outlook 2013 introduced larger pages and blocks for OST files. Next to the sizes in the table of [variants](#variants),
these are the differences:

- `cEnt` and `cEntMax` of a BTree page are 2 bytes instead of 1.
- `BBTENTRY` and the trailer of a block have an extra field, `cbInflated`: the size of the data after decompression. A
  block is compressed if this is not equal to `cb`. In our samples that is about half of all blocks, among which one
  internal block.
- The trailer of a block has 4 bytes of padding at the end.
- `bCryptMethod` is `NONE` in our samples, so the data has no encoding.

The purpose of the following is not known:

| Where         | Unknown                     | Value in our samples                                            |
| ------------- | --------------------------- | --------------------------------------------------------------- |
| Page trailer  | 8 bytes at the end          | Always 1                                                        |
| BTree page    | 10 bytes after `cLevel`     | Always 0                                                        |
| `BBTENTRY`    | 2 bytes at the end          | 1 for blocks from 57,816 bytes, 0 for blocks up to 28,291 bytes |
| Block trailer | 2 bytes before `cbInflated` | Always 2                                                        |

Contents tables also have the subnodes `0x521` and `0x541`, which are heaps with `bClientSig` `0xA5`. According to
libpff, such a heap is an array with the values of one column. In our samples the one in subnode `0x541` has all values
of the column `PidTagSentRepresentingName`, while the table itself does not show that these are stored somewhere else.
The purpose of `0x521` is not known. This does not affect messages, because contents tables are not used.

## What is verified

- **Real archives of Outlook**: 23 PST and OST files in the ANSI, Unicode and 4K variants, made by Outlook 2000 up
  to 2016. For all of these the messages, recipients and attachments are equal to what libpff returns. The unit tests
  use eight of these files, see [conftest.py](../../../tests/pff/conftest.py) for what is in them and where they are
  from.
- **OLE attachments**: 12 pictures in Rich Text emails in one of these files, which [dissect.ole][dissect-ole] can read.
- **Microsoft's own library**: [outlook-pst-rs][outlook-pst-rs] reads PST files in the ANSI and Unicode variants. All of
  the 239,000 values that both return for 79 archives are equal: properties and their names, tables, recipients,
  attachments and decompressed text. This is version 1.2.0 with a few fixes, because it can not read all objects
  otherwise.
- **Tables against objects**: the tables of a folder have the same folders and messages as the NBT, and the same values
  for their properties.
- **Damaged archives**: thousands of archives with random changes, and the damaged and hostile files of the [PST test
  corpus][corpus].
- **Outdated headers**: three archives made by the library of Aspose, one of which is in the unit tests. All 218
  messages in these are equal to what outlook-pst-rs returns, for two of the archives after correcting the header.

No archive that was made by Outlook was available for the following. The archives in the PST test corpus are made by
another implementation.

| Subject                               | How it is checked instead                                                 |
| ------------------------------------- | ------------------------------------------------------------------------- |
| `CYCLIC` encoding                     | [PST test corpus][corpus].<br>Random data, compared with [outlook-pst-rs] |
| `XXBLOCK`, `SIBLOCK`                  | [PST test corpus][corpus]                                                 |
| Decompress first, then decode         | Not checked.<br>All 4K samples have no encoding                           |
| `wVer` 15, 21, above 23 except 36     | Not checked.<br>Read like the other versions of the same variant          |
| Attachments by reference              | Not checked.<br>`open()` raises a `ValueError` if there is no data        |
| Deleted messages with only loose data | Not checked.<br>Older versions of messages are found in the same way      |

Known limitations:

- An archive can not be opened if the header does not refer to a page of each BTree, even if the rest is intact.
- If the header is outdated, the newer root pages are not used. What is only in these is recovered, and so marked as
  deleted.
- Archives with encoded data although the header says that there is no encoding, which libpff describes for ExMerge, are
  not supported.
- An EML of an appointment, contact or task only has the parts that these have in common with an email.

## Performance

| What                   | Why it is done this way                                                                   |
| ---------------------- | ----------------------------------------------------------------------------------------- |
| `crypt_permute_decode` | `bytes.translate` with a table.<br>About 4 GB/s                                           |
| `crypt_cyclic`         | Adds and subtracts a whole block at once, as one large integer.<br>About 100 MB/s         |
| `compute_crc`          | `crc32` of `dissect.util`.<br>This CRC only differs in the inverted input and output      |
| BTree pages            | Parsed once, searched with `bisect`.<br>The last 1,024 pages, nodes and blocks are cached |
| `Heap`                 | Own small cache.<br>`lru_cache` would keep the heap in memory until garbage collection    |
| `DataTree`             | An `AlignedStream`.<br>Blocks are only read when their data is needed                     |
| `Recovery`             | Skips space that was never used.<br>Checks the size in a trailer before parsing anything  |

## References

- [MS-PST: Outlook Personal Folders (.pst) File Format][ms-pst]
- [MS-OXPROPS: Exchange Server Protocols Master Property List][ms-oxprops]
- [MS-OXCDATA: Data Structures][ms-oxcdata], for the types of properties
- [MS-OXCMSG: Message and Attachment Object Protocol][ms-oxcmsg]
- [MS-OXRTFCP: Rich Text Format (RTF) Compression Algorithm][ms-oxrtfcp]
- [outlook-pst-rs][outlook-pst-rs], the open source library of Microsoft for PST files, in Rust
- [Personal Folder File (PFF) format of libpff][libpff-doc], also for the 4K variant
- [PST test corpus][corpus], generated archives that are valid, hostile or damaged

[ms-pst]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/141923d5-15ab-4ef1-a524-6dce75aae546
[ms-oxprops]:
  https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/f6ab1613-aefe-447d-a49c-18217230b148
[ms-oxcdata]:
  https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/1afa0cd9-b1a0-4520-b623-bf15030af5d8
[ms-oxcmsg]:
  https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/7fd7ec40-deec-4c06-9493-1bc06b349682
[ms-oxrtfcp]:
  https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxrtfcp/65dfe2df-1b69-43fc-8ebd-21819a7463fb
[ms-oxotask]:
  https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxotask/55600ec0-6195-4730-8436-59c7931ef27e
[libpff-doc]:
  https://github.com/libyal/libpff/blob/main/documentation/Personal%20Folder%20File%20(PFF)%20format.asciidoc
[libpst-doc]: https://www.five-ten-sg.com/libpst/rn01re05.html
[pst-sdk]: https://github.com/enrondata/microsoft-pst-sdk
[outlook-pst-rs]: https://github.com/microsoft/outlook-pst-rs
[dissect-ole]: https://github.com/fox-it/dissect.ole
[corpus]: https://github.com/nager-code/pst-test-corpus
[2.2]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/cf7df7ba-f925-459f-b643-6431ec953124
[2.2.1.1]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/a595a372-090c-42e1-913c-fad7873b202c
[2.2.2.1]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/18d7644e-cb33-4e11-95c0-34d8a84fbff6
[2.2.2.2]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/d3155aa1-ccdd-4dee-a0a9-5363ccca5352
[2.2.2.6]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/c9876f5a-664b-46a3-9887-ba63f113abf5
[2.2.2.7]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5774b4f2-cdc4-453e-996a-8c8230116930
[2.2.2.7.7.4.1]:
  https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/65b9823b-530e-430a-aa4c-d4bad9ece9d3
[2.2.2.8]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/a9c1981d-d1ea-457c-b39e-dc7fb0eb95d4
[2.2.2.8.3.1.1]:
  https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/27ffd5b2-bfac-466b-bc3f-96534c895758
[2.2.2.8.3.2]:
  https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/45688317-46fb-4038-9ed3-b845d80bdabb
[2.2.2.8.3.3]:
  https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/0c7d9bd5-e3cf-43cc-9292-a32c7b2666da
[2.3]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/77007716-7993-44fe-9b40-9526157cfc6d
[2.3.1]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/77ce49a3-3772-4d8d-bb2c-2f7520a238a6
[2.3.1.1]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/85b9e985-ea53-447f-b70c-eb82bfbdcbc9
[2.3.2]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/2dd1a95a-c8b1-4ac5-87d1-10cb8de64053
[2.3.3]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/294c83c6-ff92-42f5-b6b6-876c29fa9737
[2.3.3.2]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/7ac490ce-31af-4a75-97df-eb9d07a003fd
[2.3.4]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5e48be0d-a75a-4918-a277-50408ff96740
[2.3.4.4]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/7f5ec68f-d4fd-404f-95c3-fe3495a034ec
[2.4]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/e2e7a5aa-c89f-4fb8-b044-15ac76e5207e
[2.4.3.3]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/48468b1e-cc81-4e2b-82a7-9bf61adc948e
[2.4.4.4.2]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/7ed1b488-f119-4d0c-be70-015dd360fc6d
[2.4.4.5.2]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5a8713b7-efa5-4f6c-aba7-5de42731e00f
[2.4.7]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/e17e195d-0454-4b9b-b398-c9127a26a678
[2.5.3.1.1.1]:
  https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5959edb3-3fb0-4e35-a0dc-c043cd888fdd
[2.6.1.3.1]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/a6b9c705-4036-421b-8493-2fb2bbb9f3a1
[3.12]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/59235d49-bd76-4759-b26c-9769e97c4106
[ndb.py]: ndb.py
[encoding.py]: encoding.py
[ltp.py]: ltp.py
[messaging.py]: messaging.py
[property.py]: property.py
[c_ndb.py]: c_ndb.py
[c_ltp.py]: c_ltp.py
[c_msg.py]: c_msg.py
