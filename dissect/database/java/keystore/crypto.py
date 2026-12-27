from __future__ import annotations

import hashlib
import hmac
import math
from typing import TYPE_CHECKING

from asn1crypto import algos, core
from Crypto.Cipher import AES, ARC2, ARC4, DES, DES3
from Crypto.Util.Padding import unpad
from Crypto.Util.strxor import strxor

from dissect.database.java.keystore.exception import InvalidPasswordError, KeyStoreError

if TYPE_CHECKING:
    from asn1crypto import pkcs12
    from Crypto.Cipher._mode_cbc import CbcMode
    from Crypto.Cipher.ARC4 import ARC4Cipher

# Algorithms of Java itself, which protect the keys of JKS and JCEKS keystores
OID_JKS_PROTECTOR = "1.3.6.1.4.1.42.2.17.1.1"
OID_JCEKS_PROTECTOR = "1.3.6.1.4.1.42.2.19.1"

OID_PBMAC1 = "1.2.840.113549.1.5.14"

# The size of the SHA-1 digests in JKS and JCEKS keystores
DIGEST_SIZE = 20

# The start of a Java serialization stream
STREAM_MAGIC = b"\xac\xed"

# Java has the same limit:
# https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/com/sun/crypto/provider/KeyProtector.java
MAX_ITERATIONS = 5_000_000

# What PKCS#12 derives from a password
PURPOSE_KEY = 1
PURPOSE_IV = 2
PURPOSE_MAC = 3


def decrypt(algorithm: algos.EncryptionAlgorithm, data: bytes, password: str) -> bytes:
    """Decrypt data that is encrypted with a password.

    Args:
        algorithm: The encryption algorithm, with its parameters.
        data: The encrypted data.
        password: The password to decrypt the data with.

    Returns:
        An ASN.1 sequence or, for a secret key of a JCEKS keystore, a serialized Java object.

    Raises:
        InvalidPasswordError: If the password is incorrect.
    """
    oid = algorithm["algorithm"].dotted
    if oid == OID_JKS_PROTECTOR:
        return _decrypt_jks(data, password)

    cipher = _jceks_cipher(algorithm, password) if oid == OID_JCEKS_PROTECTOR else _pkcs_cipher(algorithm, password)
    data = cipher.decrypt(data)
    try:
        # RC4 is a stream cipher, and has no padding
        if cipher.block_size > 1:
            data = unpad(data, cipher.block_size)
        # The padding can be valid by chance if the password is incorrect
        if not data.startswith(STREAM_MAGIC):
            core.Sequence.load(data, strict=True)
    except ValueError as e:
        raise InvalidPasswordError("Invalid password") from e
    return data


def calculate_mac(mac_data: pkcs12.MacData, data: bytes, password: str) -> bytes:
    """Calculate the MAC of a PKCS#12 keystore.

    The key of the MAC is derived with the method of PKCS#12 itself, or with PBKDF2 if the algorithm is PBMAC1.

    Args:
        mac_data: The algorithm of the MAC, with its parameters.
        data: The data to calculate the MAC of.
        password: The password of the keystore.

    References:
        - https://datatracker.ietf.org/doc/html/rfc9579
    """
    algorithm = mac_data["mac"]["digest_algorithm"]
    if algorithm["algorithm"].dotted == OID_PBMAC1:
        params = algos.Pbmac1Params.load(algorithm["parameters"].dump())
        digest = params["message_auth_scheme"]["algorithm"].native
        kdf_params = params["key_derivation_func"]["parameters"]
        key = hashlib.pbkdf2_hmac(
            kdf_params["prf"]["algorithm"].native,
            password.encode(),
            kdf_params["salt"].native,
            _check_iterations(kdf_params["iteration_count"].native),
            kdf_params["key_length"].native,
        )
    else:
        digest = algorithm["algorithm"].native
        key = _derive_pkcs12(
            digest,
            password,
            mac_data["mac_salt"].native,
            mac_data["iterations"].native,
            hashlib.new(digest).digest_size,
            PURPOSE_MAC,
        )
    return hmac.digest(key, data, digest)


def _decrypt_jks(data: bytes, password: str) -> bytes:
    """Decrypt a key of a JKS keystore, which is XORed with a chain of SHA-1 digests.

    References:
        - https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/sun/security/provider/KeyProtector.java
    """
    secret = password.encode("utf-16-be")
    digest, encrypted, checksum = data[:DIGEST_SIZE], data[DIGEST_SIZE:-DIGEST_SIZE], data[-DIGEST_SIZE:]

    key_stream = b""
    while len(key_stream) < len(encrypted):
        digest = hashlib.sha1(secret + digest).digest()
        key_stream += digest
    plain = strxor(encrypted, key_stream[: len(encrypted)])

    if hashlib.sha1(secret + plain).digest() != checksum:
        raise InvalidPasswordError("Invalid password")
    return plain


def _jceks_cipher(algorithm: algos.EncryptionAlgorithm, password: str) -> CbcMode:
    """Create the cipher for a key of a JCEKS keystore, ``PBEWithMD5AndTripleDES``.

    References:
        - https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/com/sun/crypto/provider/PBES1Core.java
    """
    params = algos.Pbes1Params.load(algorithm["parameters"].dump())
    salt, iterations = params["salt"].native, params["iterations"].native

    # Each half of the salt gives a half of the key and IV
    derived = b"".join(_digest("md5", half, iterations, password.encode()) for half in (salt[:4], salt[4:]))
    return DES3.new(derived[:24], DES3.MODE_CBC, derived[24:])


def _pkcs_cipher(algorithm: algos.EncryptionAlgorithm, password: str) -> CbcMode | ARC4Cipher:
    """Create the cipher for an encryption algorithm of PKCS#5 or PKCS#12."""
    if algorithm.encryption_mode != "cbc":
        raise KeyStoreError(f"Unsupported encryption mode: {algorithm.encryption_mode}")

    digest, salt, iterations = algorithm.kdf_hmac, algorithm.kdf_salt, algorithm.kdf_iterations
    length = algorithm.key_length

    if algorithm.kdf == "pbkdf1":
        derived = _digest(digest, password.encode() + salt, iterations)
        key, iv = derived[:8], derived[8:16]
    elif algorithm.kdf == "pbkdf2":
        key = hashlib.pbkdf2_hmac(digest, password.encode(), salt, _check_iterations(iterations), length)
        iv = algorithm.encryption_iv
    else:
        key = _derive_pkcs12(digest, password, salt, iterations, length, PURPOSE_KEY)
        iv = _derive_pkcs12(digest, password, salt, iterations, 8, PURPOSE_IV)

    name = algorithm.encryption_cipher
    if name == "rc4":
        return ARC4.new(key)
    if name == "rc2":
        return ARC2.new(key, ARC2.MODE_CBC, iv, effective_keylen=length * 8)
    return {"aes": AES, "des": DES, "tripledes": DES3}[name].new(key, AES.MODE_CBC, iv)


def _derive_pkcs12(algorithm: str, password: str, salt: bytes, iterations: int, length: int, purpose: int) -> bytes:
    """Derive a key or IV from a password with the method of PKCS#12.

    References:
        - https://datatracker.ietf.org/doc/html/rfc7292#appendix-B.2
    """
    block_size = hashlib.new(algorithm).block_size

    def fill(value: bytes) -> bytes:
        """Repeat a value to fill a whole number of blocks."""
        return (value * block_size)[: math.ceil(len(value) / block_size) * block_size]

    blocks = fill(salt) + fill(password.encode("utf-16-be") + b"\x00\x00")

    derived = b""
    while len(derived) < length:
        digest = _digest(algorithm, bytes([purpose]) * block_size + blocks, iterations)
        derived += digest

        # Add the digest, plus one, to every block
        value = int.from_bytes(fill(digest), "big") + 1
        numbers = (int.from_bytes(blocks[i : i + block_size], "big") + value for i in range(0, len(blocks), block_size))
        blocks = b"".join((number % (1 << block_size * 8)).to_bytes(block_size, "big") for number in numbers)
    return derived[:length]


def _digest(algorithm: str, data: bytes, iterations: int, suffix: bytes = b"") -> bytes:
    """Calculate the digest of data, and then repeatedly of the digest itself, each time with the suffix added."""
    for _ in range(_check_iterations(iterations)):
        data = hashlib.new(algorithm, data + suffix).digest()
    return data


def _check_iterations(iterations: int) -> int:
    if iterations > MAX_ITERATIONS:
        raise KeyStoreError(f"Too many iterations: {iterations}")
    return iterations
