"""Alternate proxy protocol listeners for MitmGUI.

These layers accept SOCKS5-style tunnels spoken in other wire formats
(VLESS, VMess and Trojan), resolve the requested destination and then hand
the plaintext byte stream to the regular mitmproxy stack.  HTTP/HTTPS traffic
is therefore intercepted and decrypted like any other proxy connection, and
anything the stack cannot parse falls back to a raw TCP flow, which the GUI
shows in Tools -> Socket.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import uuid

from mitmproxy.proxy import commands
from mitmproxy.proxy import events
from mitmproxy.proxy import layer
from mitmproxy.proxy import mode_specs
from mitmproxy.proxy.layers import vmess_aead
from mitmproxy.proxy.utils import expect

# Address type mappings used by the wire formats.
_ADDRESS_TYPES_XRAY = (1, 2, 3)  # IPv4, domain, IPv6
_ADDRESS_TYPES_TROJAN = (1, 3, 4)  # IPv4, domain, IPv6


class _AltProtocolProxy(layer.Layer):
    """Parse a proxy handshake and tunnel its plaintext through mitmproxy."""

    client_prefix: bytes = b""

    def __init__(self, context) -> None:
        super().__init__(context)
        self.buf = bytearray()
        self.child_layer: layer.Layer | None = None

    @expect(events.Start, events.DataReceived, events.ConnectionClosed)
    def _handle_event(self, event: events.Event):
        if isinstance(event, events.Start):
            return
        if isinstance(event, events.ConnectionClosed):
            yield commands.CloseConnection(event.connection)
            self._handle_event = self.done
            return
        assert isinstance(event, events.DataReceived)
        self.buf += event.data
        yield from self._state()

    def _state(self):
        try:
            target, consumed = self._parse(bytes(self.buf))
        except vmess_aead.NeedMoreData:
            return
        except ValueError as exc:
            yield commands.Log(
                f"{self.context.client.peername[0]}: {exc}", logging.WARNING
            )
            yield commands.CloseConnection(self.context.client)
            self._handle_event = self.done
            return

        del self.buf[:consumed]
        self.context.server.address = target
        self.child_layer = layer.NextLayer(self.context)

        # Mirror DestinationKnown.finish_start: connect eagerly if configured.
        if (
            self.context.options.connection_strategy == "eager"
            and self.context.server.transport_protocol == "tcp"
        ):
            err = yield commands.OpenConnection(self.context.server)
            if err:
                yield commands.Log(
                    f"Unable to connect to {target[0]}:{target[1]}: {err}",
                    logging.WARNING,
                )
                yield commands.CloseConnection(self.context.client)
                self._handle_event = self.done
                return

        self._handle_event = self._relay
        if self.client_prefix:
            yield commands.SendData(self.context.client, self.client_prefix)
        yield from self._forward(events.Start())

        if self.buf:
            pending = bytes(self.buf)
            self.buf.clear()
            yield from self._relay(events.DataReceived(self.context.client, pending))

    def _relay(self, event: events.Event):
        if (
            isinstance(event, events.DataReceived)
            and event.connection is self.context.client
        ):
            try:
                plain = self._decode(event.data)
            except ValueError as exc:
                yield commands.Log(f"Protocol error: {exc}", logging.WARNING)
                yield commands.CloseConnection(self.context.client)
                self._handle_event = self.done
                return
            if not plain:
                return
            event = events.DataReceived(self.context.client, plain)
        yield from self._forward(event)

    def _forward(self, event: events.Event):
        assert self.child_layer is not None
        for command in self.child_layer.handle_event(event):
            if (
                isinstance(command, commands.SendData)
                and command.connection is self.context.client
            ):
                try:
                    command = commands.SendData(
                        command.connection, self._encode(command.data)
                    )
                except ValueError as exc:
                    yield commands.Log(f"Protocol error: {exc}", logging.WARNING)
                    yield commands.CloseConnection(self.context.client)
                    self._handle_event = self.done
                    return
            yield command

    def _parse(self, data: bytes) -> tuple[tuple[str, int], int]:
        """Return the target and the number of consumed header bytes."""
        raise NotImplementedError

    def _decode(self, data: bytes) -> bytes:
        return data

    def _encode(self, data: bytes) -> bytes:
        return data

    def done(self, _) -> layer.CommandGenerator[None]:
        yield from ()


class VlessProxy(_AltProtocolProxy):
    """VLESS over plain TCP (no TLS transport, no XTLS flows)."""

    client_prefix = b"\x00\x00"  # response: version 0, no addons

    def _parse(self, data: bytes) -> tuple[tuple[str, int], int]:
        mode = self.context.client.proxy_mode
        if not isinstance(mode, mode_specs.VlessMode):
            raise ValueError("listener is not in VLESS mode")
        if len(data) < 18:
            raise vmess_aead.NeedMoreData
        if data[0] != 0:
            raise ValueError(f"unsupported VLESS version {data[0]}")

        client_id = uuid.UUID(bytes=data[1:17])
        if client_id != uuid.UUID(mode.secret):
            raise ValueError("invalid UUID")

        offset = 17
        addon_length = data[offset]
        offset += 1
        if len(data) < offset + addon_length + 1:
            raise vmess_aead.NeedMoreData
        offset += addon_length

        command = data[offset]
        offset += 1
        if command != 1:
            raise ValueError("only VLESS TCP connections are supported")

        if len(data) < offset + 3:
            raise vmess_aead.NeedMoreData
        port = int.from_bytes(data[offset : offset + 2], "big")
        offset += 2
        host, offset = vmess_aead.read_address(
            data, offset, _ADDRESS_TYPES_XRAY
        )
        return (host, port), offset


class VmessProxy(_AltProtocolProxy):
    """VMess with the AEAD header over plain TCP."""

    def __init__(self, context) -> None:
        super().__init__(context)
        self._reader: vmess_aead.ChunkReader | None = None
        self._writer: vmess_aead.ChunkWriter | None = None

    def _parse(self, data: bytes) -> tuple[tuple[str, int], int]:
        mode = self.context.client.proxy_mode
        if not isinstance(mode, mode_specs.VmessMode):
            raise ValueError("listener is not in VMess mode")

        cmd_key = vmess_aead.command_key(uuid.UUID(mode.secret).bytes)
        plain, consumed = vmess_aead.open_request_header(cmd_key, data)
        header = vmess_aead.parse_request_header(plain)

        reader = vmess_aead.ChunkReader(
            header.request_body_key,
            header.request_body_iv,
            header.security,
            header.option,
        )
        response_key = hashlib.sha256(header.request_body_key).digest()[:16]
        response_iv = hashlib.sha256(header.request_body_iv).digest()[:16]
        writer = vmess_aead.ChunkWriter(
            response_key, response_iv, header.security, header.option
        )

        self._reader = reader
        self._writer = writer
        self.client_prefix = vmess_aead.seal_response_header(
            response_key, response_iv, header.response_header
        )
        return header.address, consumed

    def _decode(self, data: bytes) -> bytes:
        return self._reader.decode(data) if self._reader else data

    def _encode(self, data: bytes) -> bytes:
        return self._writer.encode(data) if self._writer else data


class TrojanProxy(_AltProtocolProxy):
    """Trojan over plain TCP (the reference protocol requires TLS)."""

    def _parse(self, data: bytes) -> tuple[tuple[str, int], int]:
        mode = self.context.client.proxy_mode
        if not isinstance(mode, mode_specs.TrojanMode):
            raise ValueError("listener is not in Trojan mode")

        if len(data) < 58:
            raise vmess_aead.NeedMoreData
        expected = hashlib.sha224(mode.secret.encode()).hexdigest().encode()
        if not hmac.compare_digest(bytes(data[:56]), expected):
            raise ValueError("invalid Trojan password")
        if data[56:58] != b"\r\n":
            raise ValueError("malformed Trojan request")

        if len(data) < 60:
            raise vmess_aead.NeedMoreData
        command = data[58]
        if command != 0x01:
            raise ValueError("only Trojan CONNECT requests are supported")
        host, offset = vmess_aead.read_address(data, 59, _ADDRESS_TYPES_TROJAN)

        if len(data) < offset + 4:
            raise vmess_aead.NeedMoreData
        port = int.from_bytes(data[offset : offset + 2], "big")
        offset += 2
        if data[offset : offset + 2] != b"\r\n":
            raise ValueError("malformed Trojan request")
        offset += 2
        return (host, port), offset
