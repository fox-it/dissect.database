from __future__ import annotations

from dissect.cstruct import cstruct

ltp_def = """
// 2.3.1.1 HID (Heap on Node ID) & 2.3.3.2 HNID
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/85b9e985-ea53-447f-b70c-eb82bfbdcbc9
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/7ac490ce-31af-4a75-97df-eb9d07a003fd
//
// The lower 5 bits of a HID are always 0, followed by the index of the allocation (11 bits) and of the block (16 bits).
// In the 4K format the index of the allocation is 14 bits and the index of the block is 13 bits.
// A HNID is either a HID or, if the lower 5 bits are not 0, a NID of a subnode.
typedef uint32 HID;
typedef uint32 HNID;

// 2.3.1.2 HNHDR
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/8e4ae05c-3c24-4103-b7e5-ffef6f244834
#define HN_SIGNATURE            0xec

enum HNClient : BYTE {
    TC                          = 0x7c,     // Table Context
    BTH                         = 0xb5,     // BTree-on-Heap
    PC                          = 0xbc,     // Property Context
};

struct HNHeader {
    WORD        ibHnpm;
    BYTE        bSig;                       // 0xec
    HNClient    bClientSig;
    HID         hidUserRoot;
    DWORD       rgbFillLevel;
};

// 2.3.1.3 HNPAGEHDR & 2.3.1.4 HNBITMAPHDR, the header of every other block also starts with the offset of the page map
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/9c34ecf8-36bc-45a1-a2df-ee35c6dc840a
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/822e2327-b29d-4ec4-91be-45637a438d40
struct HNPageHeader {
    WORD        ibHnpm;
};

// 2.3.1.5 HNPAGEMAP
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/291653c0-b347-4c5b-ba41-85ad780b4ba4
struct HNPageMap {
    WORD        cAlloc;
    WORD        cFree;
    WORD        rgibAlloc[cAlloc + 1];
};

// 2.3.2.1 BTHHEADER (BTree-on-Heap)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/5a6ab19e-1f44-4def-ad64-7bd82d94bd78
//
// Index records (2.3.2.2) are a key and the HID of the next level, data records (2.3.2.3) are a key and the data
struct BTHHeader {
    HNClient    bType;                      // BTH
    BYTE        cbKey;
    BYTE        cbEnt;
    BYTE        bIdxLevels;
    HID         hidRoot;
};

// 2.11.1 Property Data Types
// https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/0c77892e-288e-435a-9c49-be1c20c7afdb
enum PropertyType : WORD {
    UNSPECIFIED                 = 0x0000,
    NULL                        = 0x0001,
    INTEGER16                   = 0x0002,
    INTEGER32                   = 0x0003,
    FLOATING32                  = 0x0004,
    FLOATING64                  = 0x0005,
    CURRENCY                    = 0x0006,
    FLOATING_TIME               = 0x0007,
    ERROR_CODE                  = 0x000a,
    BOOLEAN                     = 0x000b,
    OBJECT                      = 0x000d,
    INTEGER64                   = 0x0014,
    STRING8                     = 0x001e,
    STRING                      = 0x001f,
    TIME                        = 0x0040,
    GUID                        = 0x0048,
    SERVER_ID                   = 0x00fb,
    RESTRICTION                 = 0x00fd,
    RULE_ACTION                 = 0x00fe,
    BINARY                      = 0x0102,
    MULTIPLE_INTEGER16          = 0x1002,
    MULTIPLE_INTEGER32          = 0x1003,
    MULTIPLE_FLOATING32         = 0x1004,
    MULTIPLE_FLOATING64         = 0x1005,
    MULTIPLE_CURRENCY           = 0x1006,
    MULTIPLE_FLOATING_TIME      = 0x1007,
    MULTIPLE_INTEGER64          = 0x1014,
    MULTIPLE_STRING8            = 0x101e,
    MULTIPLE_STRING             = 0x101f,
    MULTIPLE_TIME               = 0x1040,
    MULTIPLE_GUID               = 0x1048,
    MULTIPLE_BINARY             = 0x1102,
};

#define PROPERTY_TYPE_MULTIPLE  0x1000

// 2.3.3.3 PC BTH Record (Property Context)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/7daab6f5-ce65-437e-80d5-1b1be4088bd3
struct PCRecord {
    WORD        wPropId;
    PropertyType wPropType;
    char        dwValueHnid[4];             // The value itself, or a HNID if the value is larger than 4 bytes
};

// 2.3.3.5 PtypObject Properties
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/49457d57-820e-453d-bbc0-1d192a999814
struct PCObject {
    uint32      Nid;
    uint32      ulSize;
};

// 2.3.3.4.2 MV Properties with Variable-size Base Type
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/45063075-c65d-48cd-a441-f86809bcc6eb
struct PCMultiValue {
    uint32      ulCount;
    uint32      rgulDataOffsets[ulCount];   // From the start of this structure
};

// 2.3.4.1 TCINFO & 2.3.4.2 TCOLDESC (Table Context)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/45b3a0c5-d6d6-4e02-aebf-13766ff693f0
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/3a2f63cf-bb40-4559-910c-e55ec43d9cbb
struct TCColumn {
    PropertyType wPropType;                 // The lower and upper half of the property tag
    WORD        wPropId;
    WORD        ibData;
    BYTE        cbData;
    BYTE        iBit;
};

struct TCInfo {
    HNClient    bType;                      // TC
    BYTE        cCols;
    WORD        rgib[4];                    // TCI_4b, TCI_2b, TCI_1b and TCI_bm, the end of each group of columns
    HID         hidRowIndex;
    HNID        hnidRows;
    HID         hidIndex;
    TCColumn    rgTCOLDESC[cCols];
};

// 2.3.4.3.1 TCROWID
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/e20b5cf4-ea56-48b8-a8fa-e086c9b862ca
struct TCRowIDANSI {
    DWORD       dwRowID;
    WORD        dwRowIndex;
};

struct TCRowIDUnicode {
    DWORD       dwRowID;
    DWORD       dwRowIndex;
};
"""

c_ltp = cstruct().load(ltp_def)
