# References:
# - https://github.com/sqlite/sqlite/blob/a34b0794e03780b6b8d947097e53721cd510d270/src/btree.c
# - https://github.com/sqlite/sqlite/blob/a34b0794e03780b6b8d947097e53721cd510d270/src/pager.c

from __future__ import annotations

from dissect.cstruct import cstruct

sqlite2_def = """
#define SQLITE2_HEADER_MAGIC    b"** This file contains an SQLite 2.1 database **\\x00"
#define JOURNAL_HEADER_MAGIC    b"\\xd9\\xd5\\x05\\xf9\\x20\\xa1\\x63\\xd6"
#define MAGIC                   0xdae37528
#define SQLITE_PAGE_SIZE        1024
#define SQLITE_N_BTREE_META     10

typedef uint32 Pgno;

struct PageOne {
    char    zMagic[48];         /* String that identifies the file as a database */
    uint32  iMagic;             /* Integer to verify correct byte order */
    Pgno    freeList;           /* First free page in a list of all free pages */
    int32   nFree;              /* Number of pages on the free list */
    int32   aMeta[SQLITE_N_BTREE_META - 1]; /* User defined integers */
};

struct PageHdr {
    Pgno    rightChild;         /* Child page that comes after all cells on this page */
    uint16  firstCell;          /* Offset in the page of the first cell */
    uint16  firstFree;          /* Offset in the page of the first free block */
};

struct CellHdr {
    Pgno    leftChild;          /* Child page that comes before this cell */
    uint16  nKey;               /* Number of bytes in the key */
    uint16  iNext;              /* Offset in the page of next cell in sorted order */
    uint8   nKeyHi;             /* Upper 8 bits of key size for keys larger than 64K bytes */
    uint8   nDataHi;            /* Upper 8 bits of data size when the size is more than 64K */
    uint16  nData;              /* Number of bytes of data */
};

/* SQLite2 has no structure for this, so the names are those of SQLite3 */
struct JournalHdr {
    char    magic[8];
    uint32  page_count;         /* Number of pages, or 0xffffffff for all until the end of the file */
    uint32  nonce;              /* Random number that is part of every checksum */
    Pgno    initial_size;       /* Size of the database in pages before the transaction */
};
"""

c_sqlite2 = cstruct().load(sqlite2_def)
c_sqlite2_endian = {"<": c_sqlite2, ">": cstruct(endian=">").load(sqlite2_def)}
