from __future__ import annotations

from dissect.cstruct import cstruct

# References:
# - https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/sun/security/provider/JavaKeyStore.java
# - https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/com/sun/crypto/provider/JceKeyStore.java
jks_def = """
#define JKS_MAGIC               0xFEEDFEED
#define JCEKS_MAGIC             0xCECECECE

#define TAG_PRIVATE_KEY         1
#define TAG_TRUSTED_CERTIFICATE 2
#define TAG_SECRET_KEY          3       // Only in JCEKS keystores

struct Header {
    uint32          magic;
    uint32          version;
    uint32          count;              // Number of entries
};

// Written by java.io.DataOutputStream.writeUTF()
struct Utf {
    uint16          length;
    char            value[length];      // Modified UTF-8
};

struct EntryHeader {
    uint32          tag;
    Utf             alias;
    int64           date;               // Milliseconds since 1970-01-01
};

struct Data {
    uint32          length;
    char            value[length];
};
"""

c_jks = cstruct(endian=">").load(jks_def)
