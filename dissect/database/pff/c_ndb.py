from __future__ import annotations

from dissect.cstruct import cstruct

ndb_def = """
enum CryptMethod : BYTE {
    NONE                    = 0x00,         // Data blocks are not encoded
    PERMUTE                 = 0x01,         // Encoded with the Permutation algorithm
    CYCLIC                  = 0x02,         // Encoded with the Cyclic algorithm
    EDPCRYPTED              = 0x10,         // Encrypted with Windows Information Protection
};

enum MagicClient : WORD {
    PAB                     = 0x4241,
    PST                     = 0x4d53,
    OST                     = 0x4f53,
};

enum Version : WORD {
    ANSI_32                 = 0xe,
    ANSI_32_2               = 0xf,
    UNICODE_64              = 0x15,
    UNICODE_64_2            = 0x17,
    UNICODE_64_4K           = 0x24,         // OST files of Outlook 2013 and later
    UNICODE_64_WIP          = 0x25,
};

// 2.2.2.1 NID (Node ID) & 2.4.1 Special Internal NIDs
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/18d7644e-cb33-4e11-95c0-34d8a84fbff6
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/0510ece4-6853-4bef-8cc8-8df3468e3ff1
//
// The lower 5 bits are the type of the node (NIDType), the upper 27 bits are its index.
typedef uint32 NID;

#define NID_TYPE_MASK               0x1f

enum NIDType : uint32 {
    // Regular NID types
    HID                             = 0x00,
    INTERNAL                        = 0x01,
    NORMAL_FOLDER                   = 0x02,
    SEARCH_FOLDER                   = 0x03,
    NORMAL_MESSAGE                  = 0x04,
    ATTACHMENT                      = 0x05,
    SEARCH_UPDATE_QUEUE             = 0x06,
    SEARCH_CRITERIA_OBJECT          = 0x07,
    ASSOC_MESSAGE                   = 0x08,
    CONTENTS_TABLE_INDEX            = 0x0a,
    RECEIVE_FOLDER_TABLE            = 0x0b,
    OUTGOING_QUEUE_TABLE            = 0x0c,
    HIERARCHY_TABLE                 = 0x0d,
    CONTENTS_TABLE                  = 0x0e,
    ASSOC_CONTENTS_TABLE            = 0x0f,
    SEARCH_CONTENTS_TABLE           = 0x10,
    ATTACHMENT_TABLE                = 0x11,
    RECIPIENT_TABLE                 = 0x12,
    SEARCH_TABLE_INDEX              = 0x13,
    LTP                             = 0x1f,

    // Special NID types (Messaging layer)
    MESSAGE_STORE                   = 0x21,
    NAME_TO_ID_MAP                  = 0x61,
    NORMAL_FOLDER_TEMPLATE          = 0xa1,
    SEARCH_FOLDER_TEMPLATE          = 0xc1,
    ROOT_FOLDER                     = 0x122,
    SEARCH_MANAGEMENT_QUEUE         = 0x1e1,
    SEARCH_ACTIVITY_LIST            = 0x201,
    RESERVED1                       = 0x241,
    SEARCH_DOMAIN_OBJECT            = 0x261,
    SEARCH_GATHERER_QUEUE           = 0x281,
    SEARCH_GATHERER_DESCRIPTOR      = 0x2a1,
    RESERVED2                       = 0x2e1,
    RESERVED3                       = 0x301,
    SEARCH_GATHERER_FOLDER_QUEUE    = 0x321,

    // Tables inside of a message
    MESSAGE_ATTACHMENT_TABLE        = 0x671,
    MESSAGE_RECIPIENT_TABLE         = 0x692,
};

// 2.2.2.2 BID (Block ID)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/d3155aa1-ccdd-4dee-a0a9-5363ccca5352
//
// Bit 0 is reserved and must be ignored, bit 1 is set for internal blocks, the other bits are a counter.
typedef uint32 BID_A;
typedef uint64 BID_U;

#define BID_RESERVED                1
#define BID_INTERNAL                2

// 2.2.2.3 IB (Byte Index)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/7d53d413-b492-4483-b624-4e2fa2a08cf3
typedef uint32 IB_A;
typedef uint64 IB_U;

// 2.2.2.4 BREFNBT ANSI & Unicode
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/844a5ebf-488a-45fd-8fce-92a84d8e24a3
struct BREF_A {
    BID_A       bid;
    IB_A        ib;
};

struct BREF_U {
    BID_U       bid;
    IB_U        ib;
};

// 2.2.2.5 ANSI & Unicode ROOT
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/32ce8c94-4757-46c8-a169-3fd21abee584
struct RootANSI {
    DWORD       dwReserved;
    DWORD       ibFileEof;
    DWORD       ibAMapLast;
    DWORD       cbAMapFree;
    DWORD       cbPMapFree;
    BREF_A      BREFNBT;
    BREF_A      BREFBBT;
    BYTE        fAMapValid;
    BYTE        bReserved;
    WORD        wReserved;
};

struct RootUnicode {
    DWORD       dwReserved;
    QWORD       ibFileEof;
    QWORD       ibAMapLast;
    QWORD       cbAMapFree;
    QWORD       cbPMapFree;
    BREF_U      BREFNBT;
    BREF_U      BREFBBT;
    BYTE        fAMapValid;
    BYTE        bReserved;
    WORD        wReserved;
};

// 2.2.2.6 ANSI & Unicode HEADER
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/c9876f5a-664b-46a3-9887-ba63f113abf5
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/7fa4900e-cd66-46ca-8d98-ee11f6a668ac
struct Header {
    char        dwMagic[4];                 // 0x4e444221 = b"!BDN"
    DWORD       dwCRCPartial;
    MagicClient wMagicClient;
    Version     wVer;                       // 0xe, 0xf = ANSI, 0x15, >= 0x17 = Unicode, 0x24 = 4K pages, 0x25 = WIP
    WORD        wVerClient;                 // 0x13 = PST
    BYTE        bPlatformCreate;            // 0x01
    BYTE        bPlatformAccess;            // 0x01
    DWORD       dwReserved1;                // 0x00 (dwOpenDBID?)
    DWORD       dwReserved2;                // 0x00 (dwOpenClaimID?)
};

struct HeaderANSI {
    char        bidNextB[4];
    char        bidNextP[4];
    DWORD       dwUnique;
    char        rgnid[128];                 // 32 * DWORD
    RootANSI    root;                       // 40 bytes
    char        rgbFM[128];                 // 0xff
    char        rgbFP[128];                 // 0xff
    BYTE        bSentinel;                  // 0x80
    CryptMethod bCryptMethod;
    char        rgbReserved[2];             // 0x00
    char        ullReserved[8];             // 0x00
    DWORD       dwReserved;                 // 0x00
    char        rgbReserved2[3];            // 0x00
    BYTE        bReserved;                  // 0x00
    char        rgbReserved3[32];           // 0x00
};

struct HeaderUnicode {
    char        bidUnused[8];
    char        bidNextP[8];
    DWORD       dwUnique;
    char        rgnid[128];                 // 32 * DWORD
    QWORD       qwUnused;                   // qwAlign?
    RootUnicode root;                       // 72 bytes
    DWORD       dwAlign;
    char        rgbFM[128];                 // 0xff
    char        rgbFP[128];                 // 0xff
    BYTE        bSentinel;                  // 0x80
    CryptMethod bCryptMethod;
    char        rgbReserved[2];             // 0x00
    char        bidNextB[8];
    DWORD       dwCRCFull;
    char        rgbReserved2[3];            // 0x00
    BYTE        bReserved;                  // 0x00
    char        rgbReserved3[32];           // 0x00
};

// 2.2.2.7.2 AMap (Allocation Map) Page
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/43d8f556-2c0e-4976-8ec7-84e57f8b1234
//
// The first AMap page is also where the pages and blocks start.
#define FIRST_AMAP_OFFSET       0x4400
#define AMAP_INTERVAL           0x3e000
#define FIRST_AMAP_4K_OFFSET    0x22000
#define AMAP_4K_INTERVAL        0xfe8000

// 2.2.2.7.3 PMap (Page Map) Page
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/e0c59db8-970a-40df-9547-c136e8858291
#define FIRST_PMAP_OFFSET       0x4600
#define PMAP_INTERVAL           0x1f0000

// 2.2.2.7.4 Density List (DList)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/41210435-5580-417f-bfa3-dbba7083b82e
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5d426b2d-ec10-4614-b768-46813652d5e3
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/9d3c45b9-a415-446c-954f-b1b473dbb415
#define DLIST_OFFSET            0x4200

// 2.2.2.7.1 PAGETRAILER
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/f4ccb38a-930a-4db4-98df-a69c195926ba
enum PageType : BYTE {
    BBT         = 0x80,                     // Block BTree page
    NBT         = 0x81,                     // Node BTree page
    FMap        = 0x82,                     // Free Map page
    PMap        = 0x83,                     // Allocation Page Map page
    AMap        = 0x84,                     // Allocation Map page
    FPMap       = 0x85,                     // Free Page Map page
    DL          = 0x86,                     // Density List page
};

// 2.2.2.7 Page
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5774b4f2-cdc4-453e-996a-8c8230116930
#define PAGE_SIZE               512
#define PAGE_SIZE_4K            4096

struct PageTrailerANSI {
    PageType    ptype;
    PageType    ptypeRepeat;
    WORD        wSig;
    BID_A       bid;
    DWORD       dwCRC;
};

struct PageTrailerUnicode {
    PageType    ptype;
    PageType    ptypeRepeat;
    WORD        wSig;
    DWORD       dwCRC;
    BID_U       bid;
};

struct PageTrailerUnicode4K {
    PageType    ptype;
    PageType    ptypeRepeat;
    WORD        wSig;
    DWORD       dwCRC;
    BID_U       bid;
    QWORD       unknown;
};

// 2.2.2.7.7.1 BTPAGE
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/4f0cd8e7-c2d0-4975-90a4-d417cfca77f8
struct BTPageANSI {
    char            rgentries[496];
    BYTE            cEnt;
    BYTE            cEntMax;
    BYTE            cbEnt;
    BYTE            cLevel;
    // PageTrailerANSI   pageTrailer;
};

struct BTPageUnicode {
    char            rgentries[488];
    BYTE            cEnt;
    BYTE            cEntMax;
    BYTE            cbEnt;
    BYTE            cLevel;
    DWORD           dwPadding;
    // PageTrailerUnicode   pageTrailer;
};

struct BTPageUnicode4K {
    char            rgentries[4056];
    WORD            cEnt;
    WORD            cEntMax;
    BYTE            cbEnt;
    BYTE            cLevel;
    char            unknown[10];
    // PageTrailerUnicode4K   pageTrailer;
};

// 2.2.2.7.7.2 BTENTRY (Intermediate Entry)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/bc8052a3-f300-4022-be31-f0f408fffca0
struct BTEntryANSI {
    uint32          btkey;                  // NID or BID
    BREF_A          BREF;
};

struct BTEntryUnicode {
    uint64          btkey;                  // NID or BID
    BREF_U          BREF;
};

// 2.2.2.7.7.3 BBTENTRY (Leaf BBT Entry)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/53a4b926-8ac4-45c9-9c6d-8358d951dbcd
struct BBTEntryANSI {
    BREF_A          BREF;
    uint16          cb;                     // count of bytes of the raw data block, excluding trailer and padding
    uint16          cRef;                   // count of references *to* this block
};

struct BBTEntryUnicode {
    BREF_U          BREF;
    uint16          cb;
    uint16          cRef;
    DWORD           dwPadding;
};

struct BBTEntryUnicode4K {
    BREF_U          BREF;
    uint16          cb;
    uint16          cbInflated;             // equal to cb if the block is not compressed
    uint16          cRef;
    WORD            unknown;
};

// 2.2.2.7.7.4 NBTENTRY (Leaf NBT Entry)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/28fb2116-0998-4485-9844-9711b95603ba
struct NBTEntryANSI {
    NID             nid;
    BID_A           bidData;
    BID_A           bidSub;
    NID             nidParent;
};

struct NBTEntryUnicode {
    NID             nid;
    DWORD           nid_padding;
    BID_U           bidData;
    BID_U           bidSub;
    NID             nidParent;
    DWORD           dwPadding;
};

// 2.2.2.8 Block
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/a9c1981d-d1ea-457c-b39e-dc7fb0eb95d4
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/d0e6fbaf-00e3-4d4d-bea8-8ab3cdb4fde6
#define BLOCK_ALIGN             64
#define BLOCK_ALIGN_4K          512
#define MAX_BLOCK_SIZE          8192
#define MAX_BLOCK_SIZE_4K       65536

// 2.2.2.8.1 BLOCKTRAILER
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/a14943ef-70c2-403f-898c-5bc3747117e1
struct BlockTrailerANSI {
    uint16          cb;
    WORD            wSig;
    BID_A           bid;
    DWORD           dwCRC;
};

struct BlockTrailerUnicode {
    uint16          cb;
    WORD            wSig;
    DWORD           dwCRC;
    BID_U           bid;
};

struct BlockTrailerUnicode4K {
    uint16          cb;
    WORD            wSig;
    DWORD           dwCRC;
    BID_U           bid;
    WORD            unknown;
    uint16          cbInflated;             // equal to cb if the block is not compressed
    DWORD           padding;
};

// 2.2.2.8.3.2 Data Tree (XBLOCK & XXBLOCK)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5b7a6935-e83d-4917-9f62-6ce3707f09e0
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/061b6ac4-d1da-468c-b75d-0303a0a8f468
enum BlockType : BYTE {
    DATA_TREE       = 0x01,                 // XBLOCK (level 1), XXBLOCK (level 2)
    SUBNODE_TREE    = 0x02,                 // SLBLOCK (level 0), SIBLOCK (level 1)
};

struct XBlockANSI {
    BlockType       btype;
    BYTE            cLevel;
    uint16          cEnt;
    DWORD           lcbTotal;
    BID_A           rgbid[cEnt];
};

struct XBlockUnicode {
    BlockType       btype;
    BYTE            cLevel;
    uint16          cEnt;
    DWORD           lcbTotal;
    BID_U           rgbid[cEnt];
};

// 2.2.2.8.3.3 Subnode BTree (SLBLOCK & SIBLOCK)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5182eb24-4b0b-4816-aa3f-719cc6e6b018
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/729fb9bd-060a-4bbc-9b3b-8f014b487dad
struct SBlockANSI {
    BlockType       btype;
    BYTE            cLevel;
    uint16          cEnt;
};

struct SBlockUnicode {
    BlockType       btype;
    BYTE            cLevel;
    uint16          cEnt;
    DWORD           dwPadding;
};

// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/85c4d943-0779-43c5-bd98-61dc9bb5dfd6
struct SLEntryANSI {
    NID             nid;
    BID_A           bidData;
    BID_A           bidSub;
};

struct SLEntryUnicode {
    NID             nid;
    DWORD           nid_padding;
    BID_U           bidData;
    BID_U           bidSub;
};

// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/9e79c673-d2f4-49fb-a00b-51b08fd2d1e4
struct SIEntryANSI {
    NID             nid;
    BID_A           bid;
};

struct SIEntryUnicode {
    NID             nid;
    DWORD           nid_padding;
    BID_U           bid;
};
"""

c_ndb = cstruct().load(ndb_def)
