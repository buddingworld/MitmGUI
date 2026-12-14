"""Socket (raw TCP) viewer window for mitmgui.

Lists every raw TCP session mitmproxy is tracking - in particular the
connections that arrived on the alternate protocol listener and could not be
parsed as HTTP/HTTPS.  The layout mirrors the WebSocket viewer: a chat-style
session list and a per-session message log with manual send boxes.
"""

import time

from PyQt6.QtCore import QSize, Qt, QTimer
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QPushButton,
    QScrollArea,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from mitmproxy import tcp
from mitmproxy.tools.mitmgui.websocket_window import _AVATAR_COLORS
from mitmproxy.tools.mitmgui.websocket_window import _BubbleBody
from mitmproxy.tools.mitmgui.websocket_window import decode_escapes
from mitmproxy.tools.mitmgui.websocket_window import _fmt_time
from mitmproxy.tools.mitmgui.websocket_window import _looks_like_text
from mitmproxy.tools.mitmgui.websocket_window import _render
from mitmproxy.utils import human

_PROTOCOL_LABELS = {
    "socks5": "SOCKS5",
    "vless": "VLESS",
    "vmess": "VMess",
    "trojan": "Trojan",
}


def _target(flow) -> str:
    """The destination of a raw TCP session."""
    address = flow.server_conn.address
    if not address:
        return "?"
    return human.format_address(address)


def _protocol(flow) -> str:
    mode = getattr(flow.client_conn, "proxy_mode", None)
    if mode is None:
        return ""
    return _PROTOCOL_LABELS.get(mode.type_name, "")


def _session_title(flow, max_chars: int = 0) -> str:
    title = _target(flow)
    protocol = _protocol(flow)
    if protocol:
        title = f"[{protocol}] {title}"
    if max_chars and len(title) > max_chars:
        title = title[:max_chars] + "…"
    return title


def _session_preview(flow) -> str:
    if not flow.messages:
        return "[closed] No data" if not flow.live else "Connected"
    message = flow.messages[-1]
    arrow = "→" if message.from_client else "←"
    text = _render(message.content, _looks_like_text(message.content))
    if len(text) > 56:
        text = text[:53] + "..."
    prefix = "" if flow.live else "[closed] "
    return f"{prefix}{arrow} {text}"


def _session_last_time(flow) -> str:
    if flow.messages:
        return _fmt_time(flow.messages[-1].timestamp)
    if flow.client_conn.timestamp_start:
        return _fmt_time(flow.client_conn.timestamp_start)
    return ""


def _fmt_datetime(timestamp: float | None) -> str:
    """Format a connection timestamp in local time with milliseconds."""
    if not timestamp:
        return "—"
    millis = int((timestamp % 1) * 1000)
    return (
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
        + f".{millis:03d}"
    )


def _source_parts(flow) -> tuple[str, str]:
    """Return the client's (IP, port) pair."""
    peer = flow.client_conn.peername
    if not peer:
        return "?", "?"
    host = str(peer[0]) if len(peer) > 0 else "?"
    port = str(peer[1]) if len(peer) > 1 else "?"
    return host, port


def _avatar_text(flow) -> str:
    host = _target(flow)
    return host[0].upper() if host else "?"


def _avatar_color(flow) -> str:
    host = _target(flow)
    return _AVATAR_COLORS[sum(host.encode("utf-8")) % len(_AVATAR_COLORS)]


def _socket_icon():
    # Imported lazily: main_window imports this module at import time.
    from mitmproxy.tools.mitmgui.main_window import _make_icon

    return _make_icon("socket", "#6A1B9A")


class _SessionRow(QWidget):
    """Chat-contact style row: avatar, target, preview and last time."""

    def __init__(self, flow, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(8, 6, 8, 6)
        layout.setSpacing(10)

        avatar = QLabel(_avatar_text(flow))
        avatar.setFixedSize(36, 36)
        avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        avatar.setStyleSheet(
            f"background: {_avatar_color(flow)}; color: white;"
            " border-radius: 18px; font-weight: bold;"
        )
        layout.addWidget(avatar)

        column = QVBoxLayout()
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(2)

        self.title = QLabel()
        self.title.setTextFormat(Qt.TextFormat.PlainText)
        title_font = self.title.font()
        title_font.setBold(True)
        self.title.setFont(title_font)
        column.addWidget(self.title)

        self.preview = QLabel()
        self.preview.setTextFormat(Qt.TextFormat.PlainText)
        self.preview.setStyleSheet("color: rgba(128, 128, 128, 0.95);")
        column.addWidget(self.preview)

        layout.addLayout(column, 1)

        self.time = QLabel()
        self.time.setTextFormat(Qt.TextFormat.PlainText)
        self.time.setStyleSheet("color: rgba(128, 128, 128, 0.95);")
        self.time.setAlignment(
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop
        )
        layout.addWidget(self.time)

        self.update_flow(flow)

    def update_flow(self, flow) -> None:
        self.title.setText(_session_title(flow, max_chars=80))
        self.preview.setText(_session_preview(flow))
        self.time.setText(_session_last_time(flow))


class SocketWindow(QDialog):
    """Chat-style list of every raw TCP session mitmproxy has seen."""

    REFRESH_MS = 400

    def __init__(self, master, parent=None):
        super().__init__(parent)
        self._master = master
        self._flows: dict[str, object] = {}
        self._rows: dict[str, _SessionRow] = {}
        self._items: dict[str, QListWidgetItem] = {}
        self._removed: set[str] = set()
        self._views: list = []

        self.setWindowTitle("Socket Sessions")
        self.setWindowIcon(_socket_icon())
        self.resize(720, 560)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(6)

        header = QLabel("Socket Sessions")
        header_font = header.font()
        header_font.setPointSize(header_font.pointSize() + 3)
        header_font.setBold(True)
        header.setFont(header_font)
        layout.addWidget(header)

        self._list = QListWidget()
        self._list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._list.customContextMenuRequested.connect(self._show_context_menu)
        self._list.itemDoubleClicked.connect(self._on_item_double_clicked)
        layout.addWidget(self._list, 1)

        self._status = QLabel("No socket sessions captured yet.")
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setStyleSheet("color: rgba(128, 128, 128, 0.95);")
        layout.addWidget(self._status)

        self._timer = QTimer(self)
        self._timer.setInterval(self.REFRESH_MS)
        self._timer.timeout.connect(self._refresh)
        self._timer.start()
        self._refresh()

    # ── session list ──

    def _refresh(self) -> None:
        """Sync the list with the raw TCP flows the proxy is tracking."""
        try:
            flows = [
                f
                for f in self._master.view._store.values()
                if isinstance(f, tcp.TCPFlow)
            ]
        except RuntimeError:
            return  # the store changed while iterating; retry on the next tick

        seen: set[str] = set()
        for flow in flows:
            fid = str(flow.id)
            if fid in self._removed:
                continue
            seen.add(fid)
            row = self._rows.get(fid)
            if row is None:
                self._add_row(flow, fid)
            else:
                row.update_flow(flow)

        for fid in list(self._rows):
            if fid not in seen:
                self._remove_row(fid)

        count = len(self._rows)
        if count:
            self._status.setText(
                f"{count} session(s) - double-click to view the data, "
                "right-click for more actions."
            )
        else:
            self._status.setText(
                "No socket sessions captured yet. Raw TCP from the other "
                "protocol listener is listed here."
            )

    def _add_row(self, flow, fid: str) -> None:
        row = _SessionRow(flow)
        item = QListWidgetItem()
        item.setData(Qt.ItemDataRole.UserRole, fid)
        item.setSizeHint(QSize(0, max(52, row.sizeHint().height())))
        self._list.addItem(item)
        self._list.setItemWidget(item, row)
        self._flows[fid] = flow
        self._rows[fid] = row
        self._items[fid] = item

    def _remove_row(self, fid: str) -> None:
        item = self._items.pop(fid, None)
        self._rows.pop(fid, None)
        self._flows.pop(fid, None)
        if item is not None:
            self._list.takeItem(self._list.row(item))

    def _flow_at(self, item: QListWidgetItem | None):
        if item is None:
            return None
        return self._flows.get(item.data(Qt.ItemDataRole.UserRole))

    def _on_item_double_clicked(self, item: QListWidgetItem) -> None:
        flow = self._flow_at(item)
        if flow is not None:
            self._open_view(flow)

    # ── right-click menu ──

    def _show_context_menu(self, pos) -> None:
        item = self._list.itemAt(pos)
        flow = self._flow_at(item)
        if flow is None:
            return
        self._list.setCurrentItem(item)

        menu = QMenu(self)
        view_action = menu.addAction("View")
        view_action.triggered.connect(lambda _=False, f=flow: self._open_view(f))
        properties_action = menu.addAction("属性")
        properties_action.triggered.connect(
            lambda _=False, f=flow: self._open_properties(f)
        )
        menu.addSeparator()
        disconnect_action = menu.addAction("Disconnect")
        disconnect_action.setEnabled(bool(flow.live))
        disconnect_action.triggered.connect(
            lambda _=False, f=flow: self._disconnect(f)
        )
        remove_action = menu.addAction("Remove")
        remove_action.triggered.connect(
            lambda _=False, f=flow: self._remove_session(f)
        )
        menu.exec(self._list.mapToGlobal(pos))

    def _open_view(self, flow) -> None:
        """Chat-style message log with the manual send boxes."""
        dialog = _SocketViewDialog(self._master, flow, self)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self._views.append(dialog)
        dialog.destroyed.connect(
            lambda _=None, d=dialog: d in self._views and self._views.remove(d)
        )
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()

    def _open_properties(self, flow) -> None:
        """Read-only properties: time, source IP/port and destination."""
        dialog = _SocketPropertiesDialog(flow, self)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self._views.append(dialog)
        dialog.destroyed.connect(
            lambda _=None, d=dialog: d in self._views and self._views.remove(d)
        )
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()

    def _disconnect(self, flow) -> None:
        """Abort the TCP connection on the proxy event loop."""
        if not flow.live:
            self._status.setText("Connection is already closed.")
            return
        if self._master._loop is not None:
            self._master._loop.call_soon_threadsafe(
                self._master.proxyserver.abort_flow, flow
            )
            self._status.setText("Closing the connection...")

    def _remove_session(self, flow) -> None:
        """Drop the session from this window (the proxy keeps capturing it)."""
        fid = str(flow.id)
        self._removed.add(fid)
        self._remove_row(fid)
        self._status.setText("Session removed from this list.")


class _SocketPropertiesDialog(QDialog):
    """Read-only properties of one raw TCP session."""

    def __init__(self, flow, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"属性 - {_session_title(flow, max_chars=80)}")
        self.setWindowIcon(_socket_icon())
        self.setMinimumWidth(360)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)

        peer_host, peer_port = _source_parts(flow)
        start = flow.client_conn.timestamp_start or getattr(
            flow, "timestamp_created", None
        )
        end = flow.client_conn.timestamp_end
        protocol = _protocol(flow) or "—"
        state = "连接中" if flow.live else "已关闭"

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        for label, value in (
            ("连接时间", _fmt_datetime(start)),
            ("结束时间", _fmt_datetime(end) if end else "—"),
            ("来源 IP", peer_host),
            ("来源端口", peer_port),
            ("目标地址", _target(flow)),
            ("协议", protocol),
            ("状态", state),
        ):
            value_label = QLabel(value)
            value_label.setTextFormat(Qt.TextFormat.PlainText)
            value_label.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
                | Qt.TextInteractionFlag.TextSelectableByKeyboard
            )
            form.addRow(f"{label}:", value_label)
        layout.addLayout(form)

        close_row = QHBoxLayout()
        close_row.addStretch(1)
        close_btn = QPushButton("关闭")
        close_btn.clicked.connect(self.close)
        close_row.addWidget(close_btn)
        layout.addLayout(close_row)


class _SocketViewDialog(QDialog):
    """Chat-style log of one raw TCP session with two manual send boxes."""

    REFRESH_MS = 400
    MAX_BUBBLE_WIDTH = 936
    PREVIEW_LINES = 3

    def __init__(self, master, flow, parent=None):
        super().__init__(parent)
        self._master = master
        self._flow = flow
        self._shown = 0

        self.setWindowTitle(f"Socket - {_session_title(flow, max_chars=80)}")
        self.setWindowIcon(_socket_icon())
        self.resize(1100, 620)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(6)

        self._header = QTextEdit()
        self._header.setReadOnly(True)
        self._header.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        layout.addWidget(self._header)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        container = QWidget()
        self._bubbles = QVBoxLayout(container)
        self._bubbles.setContentsMargins(6, 6, 6, 6)
        self._bubbles.setSpacing(8)
        self._bubbles.addStretch(1)
        scroll.setWidget(container)
        self._scroll = scroll
        layout.addWidget(scroll, 1)

        layout.addWidget(self._build_send_row("Server → Client", True))
        layout.addWidget(self._build_send_row("Client → Server", False))

        self._status = QLabel("Ready.")
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setStyleSheet("color: rgba(128, 128, 128, 0.95);")
        layout.addWidget(self._status)

        self._timer = QTimer(self)
        self._timer.setInterval(self.REFRESH_MS)
        self._timer.timeout.connect(self._refresh)
        self._timer.start()
        self._refresh()

    def _build_send_row(self, caption: str, to_client: bool) -> QWidget:
        row = QWidget()
        line = QHBoxLayout(row)
        line.setContentsMargins(0, 0, 0, 0)
        line.setSpacing(6)

        label = QLabel(caption)
        label.setFixedWidth(130)

        edit = QLineEdit()
        edit.setFont(QFont("Consolas", 10))
        edit.setPlaceholderText(
            r"Payload, e.g. \x16\x03\x01  (\xNN and \uNNNN are decoded)"
        )

        send = QPushButton("Send")
        send.clicked.connect(lambda: self._send(to_client, edit))
        edit.returnPressed.connect(lambda: self._send(to_client, edit))

        line.addWidget(label)
        line.addWidget(edit, 1)
        line.addWidget(send)
        return row

    # ── message log ──

    def _refresh(self) -> None:
        messages = list(self._flow.messages)
        self._update_header()

        if len(messages) < self._shown:
            self._rebuild(messages)
            return
        if len(messages) == self._shown:
            return

        at_bottom = self._at_bottom()
        for message in messages[self._shown :]:
            self._add_bubble(message)
        self._shown = len(messages)
        if at_bottom:
            QTimer.singleShot(0, self._scroll_to_bottom)

    def _rebuild(self, messages: list) -> None:
        while self._bubbles.count() > 1:  # keep the trailing stretch
            item = self._bubbles.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        self._shown = 0
        for message in messages:
            self._add_bubble(message)
        self._shown = len(messages)

    def _add_bubble(self, message) -> None:
        from_client = message.from_client
        direction = "Client → Server" if from_client else "Server → Client"
        is_text = _looks_like_text(message.content)
        kind = "TEXT" if is_text else "BINARY"
        header = (
            f"{_fmt_time(message.timestamp)} · {direction} · {kind}"
            f" · {len(message.content)} B"
        )
        body = _render(message.content, is_text)

        bubble = QWidget()
        bubble.setMaximumWidth(self.MAX_BUBBLE_WIDTH)
        column = QVBoxLayout(bubble)
        column.setContentsMargins(10, 7, 10, 7)
        column.setSpacing(3)
        shade = "rgba(0, 122, 255, 0.16)" if from_client else "rgba(128, 128, 128, 0.18)"
        bubble.setStyleSheet(f"background: {shade}; border-radius: 10px;")

        caption = QLabel(header)
        caption.setTextFormat(Qt.TextFormat.PlainText)
        caption.setStyleSheet(
            "background: transparent; color: rgba(128, 128, 128, 0.95);"
            " font-size: 10px;"
        )
        column.addWidget(caption)

        content = _BubbleBody(body or "(empty)", self.MAX_BUBBLE_WIDTH - 20)
        column.addWidget(content)

        width = self.MAX_BUBBLE_WIDTH - 20
        preview_h = content.fontMetrics().lineSpacing() * self.PREVIEW_LINES
        if content.text_height(width) > preview_h + 2:
            char_w = content.fontMetrics().horizontalAdvance("0") or 1
            preview = body[: width // char_w * self.PREVIEW_LINES]
            while preview:
                content.setPlainText(preview.rstrip() + "…")
                if content.text_height(width) <= preview_h + 2:
                    break
                preview = preview[: len(preview) * 9 // 10]
            else:
                content.setPlainText("…")
            more = QLabel('<a href="#more">Show more</a>')
            more.setTextFormat(Qt.TextFormat.RichText)
            more.setTextInteractionFlags(
                Qt.TextInteractionFlag.LinksAccessibleByMouse
            )
            more.setStyleSheet("background: transparent; font-size: 10px;")
            more.linkActivated.connect(
                lambda _=None, m=message, c=content, w=more:
                    self._expand_bubble(m, c, w)
            )
            column.addWidget(more)

        row = QWidget()
        line = QHBoxLayout(row)
        line.setContentsMargins(0, 0, 0, 0)
        if from_client:
            line.addStretch(1)
            line.addWidget(bubble)
        else:
            line.addWidget(bubble)
            line.addStretch(1)
        self._bubbles.insertWidget(self._bubbles.count() - 1, row)

    def _expand_bubble(self, message, content: "_BubbleBody", more: QLabel) -> None:
        content.setPlainText(
            _render(message.content, _looks_like_text(message.content)) or "(empty)"
        )
        content.fit_height()
        more.deleteLater()

    def _update_header(self) -> None:
        protocol = _protocol(self._flow)
        state = "open" if self._flow.live else "closed"
        text = f"{_target(self._flow)} · {state}"
        if protocol:
            text = f"[{protocol}] {text}"
        if self._flow.error:
            text += f" · error: {getattr(self._flow.error, 'msg', self._flow.error)}"
        self._header.setPlainText(text)
        fm = self._header.fontMetrics()
        doc_h = int(self._header.document().size().height())
        self._header.setFixedHeight(min(doc_h + 10, fm.lineSpacing() * 5 + 10))

    # ── manual sending ──

    def _send(self, to_client: bool, edit: QLineEdit) -> None:
        text = edit.text()
        if not text:
            self._set_status("Type a payload first.")
            return
        if not self._flow.live:
            self._set_status("Connection is closed - cannot send.")
            return
        if self._master._loop is None:
            self._set_status("Proxy is not running.")
            return

        payload = decode_escapes(text)
        self._master._loop.call_soon_threadsafe(
            self._master.proxyserver.inject_tcp,
            self._flow,
            to_client,
            payload,
        )
        edit.clear()
        self._set_status(
            f"Sent {len(payload)} byte(s) "
            f"{'to the client' if to_client else 'to the server'}."
        )
        QTimer.singleShot(self.REFRESH_MS, self._refresh)

    def _set_status(self, text: str) -> None:
        self._status.setText(text)

    # ── scrolling ──

    def _at_bottom(self) -> bool:
        bar = self._scroll.verticalScrollBar()
        return bar.value() >= bar.maximum() - 4

    def _scroll_to_bottom(self) -> None:
        bar = self._scroll.verticalScrollBar()
        bar.setValue(bar.maximum())
