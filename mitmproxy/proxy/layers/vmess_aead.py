"""VMess (AEAD) wire format helpers.

This implements the server side of the VMess AEAD protocol: opening the
request header sent by the client and sealing/opening the chunked body in
both directions.  The layout and the KDF mirror v2ray/Xray; the KDF reference
values are the ones produced by ``proxy/vmess/aead/kdf.go``.

Only the plain TCP transport is supported here (i.e. no TLS, WebSocket or
gRPC wrapping) and only the AEAD header, which every current client sends.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import time
import zlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers import modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# KDF salt/info strings, see proxy/vmess/aead/consts.go.
SALT_KDF = b"VMess AEAD KDF"
SALT_AUTH_ID = b"AES Auth ID Encryption"
SALT_HEADER_LEN_KEY = b"VMess Header AEAD Key_Length"
SALT_HEADER_LEN_IV = b"VMess Header AEAD Nonce_Length"
SALT_HEADER_KEY = b"VMess Header AEAD Key"
SALT_HEADER_IV = b"VMess Header AEAD Nonce"
SALT_RESP_LEN_KEY = b"AEAD Resp Header Len Key"
SALT_RESP_LEN_IV = b"AEAD Resp Header Len IV"
SALT_RESP_KEY = b"AEAD Resp Header Key"
SALT_RESP_IV = b"AEAD Resp Header IV"

# Request command values.
COMMAND_TCP = 0x01
COMMAND_UDP = 0x02
COMMAND_MUX = 0x03

# Request option bits.
OPTION_CHUNK_STREAM = 0x01
OPTION_CHUNK_MASKING = 0x04
OPTION_GLOBAL_PADDING = 0x08
OPTION_AUTHENTICATED_LENGTH = 0x10

# Security type values.
SECURITY_LEGACY = 1
SECURITY_AUTO = 2
SECURITY_AES128_GCM = 3
SECURITY_CHACHA20_POLY1305 = 4
SECURITY_NONE = 5

AUTH_ID_MAX_SKEW = 120  # seconds
MAX_CHUNK_SIZE = 32 * 1024
_TAG_SIZE = 16


class NeedMoreData(Exception):
    """The buffer does not contain a complete header/chunk yet."""


@dataclass(frozen=True)
class RequestHeader:
    """The decoded part of a VMess request header we care about."""

    address: tuple[str, int]
    command: int
    security: int
    option: int
    request_body_key: bytes
    request_body_iv: bytes
    response_header: int


def command_key(uuid_bytes: bytes) -> bytes:
    """``ID.CmdKey()``: MD5(UUID || fixed salt)."""
    return hashlib.md5(
        uuid_bytes + b"c48619fe-8f02-49e0-b9e9-edf763e17e21"
    ).digest()


# ── KDF ──


class _Sha256:
    """Minimal mutable hash object used by the nested-HMAC KDF."""

    def __init__(self) -> None:
        self._hash = hashlib.sha256()

    def write(self, data: bytes) -> None:
        self._hash.update(data)

    def sum(self) -> bytes:
        # Like Go's hash.Sum, this does not reset the state.
        return self._hash.digest()

    def size(self) -> int:
        return self._hash.digest_size

    def block_size(self) -> int:
        return self._hash.block_size


class _NestedHmac:
    """HMAC over an arbitrary hash object, following Go's crypto/hmac."""

    def __init__(self, factory, key: bytes) -> None:
        self._inner = factory()
        self._outer = factory()
        self._size = self._inner.size()
        self._block_size = self._inner.block_size()
        if len(key) > self._block_size:
            hashed = factory()
            hashed.write(key)
            key = hashed.sum()
        padded = key.ljust(self._block_size, b"\0")
        self._ipad = bytes(value ^ 0x36 for value in padded)
        self._opad = bytes(value ^ 0x5C for value in padded)
        self._inner.write(self._ipad)

    def write(self, data: bytes) -> None:
        self._inner.write(data)

    def sum(self) -> bytes:
        inner = self._inner.sum()
        self._outer.write(self._opad)
        self._outer.write(inner)
        return self._outer.sum()

    def size(self) -> int:
        return self._size

    def block_size(self) -> int:
        return self._block_size


def kdf(key: bytes, *path: bytes) -> bytes:
    """The nested-HMAC-SHA256 KDF used by VMess AEAD."""

    def root() -> _NestedHmac:
        return _NestedHmac(_Sha256, SALT_KDF)

    factory = root
    for part in path:
        parent = factory

        def nested(parent=parent, part=part) -> _NestedHmac:
            return _NestedHmac(parent, part)

        factory = nested
    digest = factory()
    digest.write(key)
    return digest.sum()


def kdf16(key: bytes, *path: bytes) -> bytes:
    return kdf(key, *path)[:16]


# ── Request header ──


def _open_auth_id(cmd_key: bytes, auth_id: bytes) -> int:
    """Decrypt and validate an AuthID, returning its timestamp."""
    key = kdf16(cmd_key, SALT_AUTH_ID)
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    plain = decryptor.update(auth_id) + decryptor.finalize()
    timestamp = int.from_bytes(plain[:8], "big", signed=True)
    if int.from_bytes(plain[12:], "big") != zlib.crc32(plain[:12]):
        raise ValueError("invalid authentication ID")
    if timestamp < 0 or abs(timestamp - time.time()) > AUTH_ID_MAX_SKEW:
        raise ValueError("authentication ID timestamp is out of range")
    return timestamp


def open_request_header(cmd_key: bytes, data: bytes) -> tuple[bytes, int]:
    """Open the AEAD request header.

    Returns ``(plaintext, consumed)`` where ``consumed`` includes the AuthID
    and the AEAD framing.  Raises ``NeedMoreData`` if ``data`` is incomplete
    and ``ValueError`` if authentication fails or the header is malformed.
    """
    if len(data) < 16:
        raise NeedMoreData
    _open_auth_id(cmd_key, data[:16])

    if len(data) < 42:
        raise NeedMoreData
    auth_id = data[:16]
    encrypted_length = data[16:34]
    connection_nonce = data[34:42]

    length_key = kdf16(cmd_key, SALT_HEADER_LEN_KEY, auth_id, connection_nonce)
    length_nonce = kdf(cmd_key, SALT_HEADER_LEN_IV, auth_id, connection_nonce)[:12]
    try:
        decrypted_length = AESGCM(length_key).decrypt(
            length_nonce, encrypted_length, auth_id
        )
    except InvalidTag:
        raise ValueError("invalid VMess request header length") from None
    length = int.from_bytes(decrypted_length, "big")

    end = 42 + length + _TAG_SIZE
    if len(data) < end:
        raise NeedMoreData

    payload_key = kdf16(cmd_key, SALT_HEADER_KEY, auth_id, connection_nonce)
    payload_nonce = kdf(cmd_key, SALT_HEADER_IV, auth_id, connection_nonce)[:12]
    try:
        plain = AESGCM(payload_key).decrypt(
            payload_nonce, data[42:end], auth_id
        )
    except InvalidTag:
        raise ValueError("invalid VMess request header") from None
    return plain, end


def parse_request_header(plain: bytes) -> RequestHeader:
    """Parse the decrypted VMess request header payload."""
    if len(plain) < 42:
        raise ValueError("request header is too short")

    body = plain[:-4]
    if _fnv1a(body) != int.from_bytes(plain[-4:], "big"):
        raise ValueError("request header checksum mismatch")

    if body[0] != 1:
        raise ValueError(f"unsupported VMess version {body[0]}")

    request_body_iv = body[1:17]
    request_body_key = body[17:33]
    response_header = body[33]
    option = body[34]
    security_byte = body[35]
    padding_len = security_byte >> 4
    security = security_byte & 0x0F
    command = body[37]

    if command == COMMAND_MUX:
        raise ValueError("VMess mux is not supported")
    if command == COMMAND_UDP:
        raise ValueError("VMess UDP is not supported")
    if command != COMMAND_TCP:
        raise ValueError(f"unsupported VMess command {command}")

    offset = 38
    if len(body) < offset + 3:
        raise ValueError("request header is too short")
    port = int.from_bytes(body[offset : offset + 2], "big")
    offset += 2
    try:
        host, offset = read_address(body, offset, address_types=(1, 2, 3))
    except NeedMoreData:
        raise ValueError("request header is too short") from None
    offset += padding_len
    if offset != len(body):
        raise ValueError("invalid request header padding")

    if security in (SECURITY_LEGACY, SECURITY_AUTO):
        raise ValueError("unsupported VMess security type")
    if security not in (SECURITY_NONE, SECURITY_AES128_GCM, SECURITY_CHACHA20_POLY1305):
        raise ValueError(f"unsupported VMess security type {security}")

    return RequestHeader(
        address=(host, port),
        command=command,
        security=security,
        option=option,
        request_body_key=request_body_key,
        request_body_iv=request_body_iv,
        response_header=response_header,
    )


def seal_response_header(
    response_key: bytes, response_iv: bytes, response_header: int, option: int = 0
) -> bytes:
    """Build the AEAD response header that the client expects first."""
    payload = bytes([response_header, option, 0x00, 0x00])

    length_key = kdf16(response_key, SALT_RESP_LEN_KEY)
    length_nonce = kdf(response_iv, SALT_RESP_LEN_IV)[:12]
    encrypted_length = AESGCM(length_key).encrypt(
        length_nonce, len(payload).to_bytes(2, "big"), None
    )

    payload_key = kdf16(response_key, SALT_RESP_KEY)
    payload_nonce = kdf(response_iv, SALT_RESP_IV)[:12]
    encrypted_payload = AESGCM(payload_key).encrypt(
        payload_nonce, payload, None
    )
    return encrypted_length + encrypted_payload


# ── Body framing ──


class _ShakeStream:
    """Sequential SHAKE128 output, as used for chunk masking/padding."""

    def __init__(self, seed: bytes) -> None:
        self._seed = seed
        self._buffer = b""
        self._position = 0

    def read(self, size: int) -> bytes:
        needed = self._position + size
        if needed > len(self._buffer):
            # digest(n) is a prefix of the XOF output, so recomputing a
            # longer prefix is always correct.
            length = max(needed, len(self._buffer) * 2, 64)
            self._buffer = hashlib.shake_128(self._seed).digest(length)
        result = self._buffer[self._position : needed]
        self._position = needed
        return result


def _chacha_key(key: bytes) -> bytes:
    first = hashlib.md5(key).digest()
    return first + hashlib.md5(first).digest()


def _chunk_nonce(body_iv: bytes, counter: int) -> bytes:
    nonce = bytearray(body_iv[:12])
    nonce[0:2] = counter.to_bytes(2, "big")
    return bytes(nonce)


class ChunkReader:
    """Decrypts the VMess body sent by the client."""

    def __init__(self, body_key: bytes, body_iv: bytes, security: int, option: int):
        self._security = security
        self._chunked = bool(option & OPTION_CHUNK_STREAM)
        self._masking = bool(option & OPTION_CHUNK_MASKING)
        self._padding = bool(option & OPTION_GLOBAL_PADDING)
        if option & OPTION_AUTHENTICATED_LENGTH:
            raise ValueError("authenticated chunk length is not supported")
        if security not in (SECURITY_NONE, SECURITY_AES128_GCM, SECURITY_CHACHA20_POLY1305):
            raise ValueError("unsupported VMess security type")
        if security == SECURITY_NONE and not self._chunked:
            self._raw = True
            self._aead = None
        else:
            self._raw = False
            if self._padding and not self._masking:
                raise ValueError("global padding requires chunk masking")
            if security == SECURITY_AES128_GCM:
                self._aead = AESGCM(body_key)
            elif security == SECURITY_CHACHA20_POLY1305:
                self._aead = ChaCha20Poly1305(_chacha_key(body_key))
            else:
                self._aead = None
            self._shake = _ShakeStream(body_iv) if self._masking else None
            self._iv = body_iv
            self._counter = 0
            if security == SECURITY_NONE:
                # Chunk stream without encryption still uses the plain 2-byte
                # size prefix, and ignores padding like v2ray does.
                self._padding = False
        self._buffer = bytearray()
        self._pending: tuple[int, int] | None = None
        self._eof = False

    @property
    def eof(self) -> bool:
        return self._eof

    def decode(self, data: bytes) -> bytes:
        if self._eof:
            return b""
        self._buffer += data
        if self._raw:
            result = bytes(self._buffer)
            self._buffer.clear()
            return result

        output = bytearray()
        while not self._eof:
            if self._pending is None:
                if len(self._buffer) < 2:
                    break
                # v2ray consumes the padding mask before the size mask.
                padding = self._next_padding()
                size = self._next_size()
                self._pending = (size, padding)
            size, padding = self._pending

            if self._aead is None:
                if size == 0:
                    self._consume(2)
                    self._eof = True
                    break
                if len(self._buffer) < 2 + size:
                    break
                output += self._buffer[2 : 2 + size]
                self._consume(2 + size)
                continue

            if size == _TAG_SIZE + padding:
                self._consume(2)
                self._eof = True
                break
            if size < _TAG_SIZE + padding:
                raise ValueError("invalid VMess chunk size")
            if len(self._buffer) < 2 + size:
                break
            ciphertext = bytes(self._buffer[2 : 2 + size - padding])
            self._consume(2 + size)
            nonce = _chunk_nonce(self._iv, self._counter)
            self._counter += 1
            try:
                output += self._aead.decrypt(nonce, ciphertext, b"")
            except InvalidTag:
                raise ValueError("invalid VMess chunk authentication") from None
        return bytes(output)

    def _consume(self, size: int) -> None:
        del self._buffer[:size]
        self._pending = None

    def _next_padding(self) -> int:
        return self._shake.read(2)[1] % 64 if self._padding else 0

    def _next_size(self) -> int:
        raw = self._buffer[:2]
        if self._masking:
            mask = self._shake.read(2)
            return int.from_bytes(raw, "big") ^ int.from_bytes(mask, "big")
        return int.from_bytes(raw, "big")


class ChunkWriter:
    """Encrypts the VMess body sent to the client."""

    def __init__(self, body_key: bytes, body_iv: bytes, security: int, option: int):
        self._security = security
        self._chunked = bool(option & OPTION_CHUNK_STREAM)
        self._masking = bool(option & OPTION_CHUNK_MASKING)
        self._padding = bool(option & OPTION_GLOBAL_PADDING)
        if security not in (SECURITY_NONE, SECURITY_AES128_GCM, SECURITY_CHACHA20_POLY1305):
            raise ValueError("unsupported VMess security type")
        if security == SECURITY_NONE and not self._chunked:
            self._raw = True
            self._aead = None
        else:
            self._raw = False
            if self._padding and not self._masking:
                raise ValueError("global padding requires chunk masking")
            if security == SECURITY_AES128_GCM:
                self._aead = AESGCM(body_key)
            elif security == SECURITY_CHACHA20_POLY1305:
                self._aead = ChaCha20Poly1305(_chacha_key(body_key))
            else:
                self._aead = None
            self._shake = _ShakeStream(body_iv) if self._masking else None
            self._iv = body_iv
            self._counter = 0
            if security == SECURITY_NONE:
                self._padding = False

    def encode(self, data: bytes) -> bytes:
        if not data:
            return b""
        if self._raw:
            return data

        output = bytearray()
        for start in range(0, len(data), MAX_CHUNK_SIZE):
            chunk = data[start : start + MAX_CHUNK_SIZE]
            padding = self._next_padding()
            if self._aead is None:
                self._write_size(output, len(chunk))
                output += chunk
                continue
            nonce = _chunk_nonce(self._iv, self._counter)
            self._counter += 1
            encrypted = self._aead.encrypt(nonce, chunk, b"")
            self._write_size(output, len(encrypted) + padding)
            output += encrypted
            if padding:
                output += os.urandom(padding)
        return bytes(output)

    def _next_padding(self) -> int:
        return self._shake.read(2)[1] % 64 if self._padding else 0

    def _write_size(self, output: bytearray, size: int) -> None:
        if self._masking:
            mask = self._shake.read(2)
            size ^= int.from_bytes(mask, "big")
        output += size.to_bytes(2, "big")


# ── Address parsing ──


def read_address(
    data: bytes, offset: int, address_types: tuple[int, int, int]
) -> tuple[str, int]:
    """Read a VMess/VLESS address (type byte first)."""
    ipv4, domain, ipv6 = address_types
    if len(data) < offset + 1:
        raise NeedMoreData
    address_type = data[offset]
    offset += 1
    if address_type == ipv4:
        if len(data) < offset + 4:
            raise NeedMoreData
        host = ".".join(str(byte) for byte in data[offset : offset + 4])
        return host, offset + 4
    if address_type == ipv6:
        if len(data) < offset + 16:
            raise NeedMoreData
        host = str(ipaddress.IPv6Address(data[offset : offset + 16]))
        return host, offset + 16
    if address_type == domain:
        if len(data) < offset + 1:
            raise NeedMoreData
        length = data[offset]
        offset += 1
        if len(data) < offset + length:
            raise NeedMoreData
        host = data[offset : offset + length].decode("ascii", "replace")
        if not host:
            raise ValueError("empty domain name")
        return host, offset + length
    raise ValueError(f"unsupported address type {address_type}")


def _fnv1a(data: bytes) -> int:
    """FNV-1a 32-bit, matching Go's hash/fnv New32a."""
    value = 0x811C9DC5
    for byte in data:
        value ^= byte
        value = (value * 0x01000193) & 0xFFFFFFFF
    return value
