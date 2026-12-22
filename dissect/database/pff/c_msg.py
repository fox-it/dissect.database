from __future__ import annotations

from dissect.cstruct import cstruct

msg_def = """
// 2.4.7.1 NAMEID (Named Property Lookup Map)
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/0d6b4781-92c5-4d49-b24b-b783557098d1
#define NAMED_PROPERTY_ID           0x8000  // The ID of the first named property

struct NameID {
    DWORD       dwPropertyID;               // The numerical ID, or the offset of the name in the string stream
    WORD        N:1;                        // Set if the property has a name instead of a numerical ID
    WORD        wGuid:15;                   // The property set
    WORD        wPropIdx;
};

// 2.4.7.4 The String Stream
// https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/bbf3cbf6-74f4-48f0-899d-7d79650c021f
#define MAX_NAME_SIZE               0x0400  // Not in the specification, to not use too much memory for damaged names

struct NameIDString {
    DWORD       cbName;
    wchar       wzName[cbName / 2];
};

// 2.2.1.6 PidTagMessageFlags
// https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366
flag MessageFlags : uint32 {
    READ                            = 0x0001,
    UNMODIFIED                      = 0x0002,
    SUBMITTED                       = 0x0004,
    UNSENT                          = 0x0008,
    HAS_ATTACHMENT                  = 0x0010,
    FROM_ME                         = 0x0020,
    ASSOCIATED                      = 0x0040,
    RESEND                          = 0x0080,
    NOTIFY_READ                     = 0x0100,
    NOTIFY_UNREAD                   = 0x0200,
    EVER_READ                       = 0x0400,
    INTERNET                        = 0x2000,
    UNTRUSTED                       = 0x8000,
};

// 2.2.2.9 PidTagAttachMethod
// https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/252923d6-dd41-468b-9c57-d3f68051a516
enum AttachMethod : uint32 {
    NONE                            = 0,
    BY_VALUE                        = 1,
    BY_REFERENCE                    = 2,
    BY_REFERENCE_ONLY               = 4,
    EMBEDDED_MESSAGE                = 5,
    STORAGE                         = 6,    // An OLE object
    BY_WEB_REFERENCE                = 7,
};

// 2.2.2.18 PidTagAttachFlags
// https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/af8700bc-9d2a-47e4-b107-5ebf4467a418
flag AttachFlags : uint32 {
    INVISIBLE_IN_HTML               = 0x0001,
    INVISIBLE_IN_RTF                = 0x0002,
    RENDERED_IN_BODY                = 0x0004,
};

// 2.1.3.1.1 RTF Compression ABNF Grammar (PidTagRtfCompressed)
// https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxrtfcp/a1f226ed-31e3-4565-9d26-af3c6714c93f
enum RTFCompressionType : DWORD {
    COMPRESSED                      = 0x75465a4c,           // b"LZFu"
    UNCOMPRESSED                    = 0x414c454d,           // b"MELA"
};

struct RTFHeader {
    DWORD       COMPSIZE;                   // The size of the data and of the fields after this one
    DWORD       RAWSIZE;                    // The size of the data after decompression
    RTFCompressionType COMPTYPE;
    DWORD       CRC;
};

// 2.2.3.1 PidTagRecipientType
// https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/144ae256-8cf2-45a1-a297-221b44f68cfe
enum RecipientType : uint8 {
    ORIGINATOR                      = 0,
    TO                              = 1,
    CC                              = 2,
    BCC                             = 3,
};

// 2.2.2.2.2 PidLidTaskStatus
// https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxotask/839a9304-3445-4f52-a879-833817e1dd5a
enum TaskStatus : uint32 {
    NOT_STARTED                     = 0,
    IN_PROGRESS                     = 1,
    COMPLETE                        = 2,
    WAITING                         = 3,
    DEFERRED                        = 4,
};

// 2.2.1.1 PidLidNoteColor
// https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxonote/57c943ca-852c-4dca-b291-deecf24454af
enum NoteColor : uint32 {
    BLUE                            = 0,
    GREEN                           = 1,
    PINK                            = 2,
    YELLOW                          = 3,
    WHITE                           = 4,
};
"""

c_msg = cstruct().load(msg_def)
