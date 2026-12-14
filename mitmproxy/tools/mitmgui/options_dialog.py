"""Options dialog for mitmgui with Https / Connections / Gateway tabs."""

import base64
import json
import math
import os
import random
import secrets
import string
import datetime
import uuid
from urllib.parse import quote

from PyQt6.QtCore import Qt, QPointF, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QIcon, QPainter, QPixmap, QFont, QPen
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QSlider,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from mitmproxy.net import local_ip
from mitmproxy.tools.mitmgui import themes
from mitmproxy.tools.mitmgui.config import AppConfig
from mitmproxy.tools.mitmgui.mcp_server import MCP_URL


class OptionsDialog(QDialog):
    """Configuration dialog with Https / Connections / Gateway tabs."""

    session_list_font_size_changed = pyqtSignal(int)
    mcp_enabled_changed = pyqtSignal(bool)
    mcp_status_requested = pyqtSignal()

    def __init__(self, config: AppConfig, parent=None):
        super().__init__(parent)
        self._config = config
        self._original_data = self._snapshot()
        self._modified = False
        self._lan_ip: str | None = None

        self.setWindowTitle("Options")
        self.setMinimumSize(500, 400)
        # Generate a gear icon
        pixmap = QPixmap(64, 64)
        pixmap.fill(Qt.GlobalColor.transparent)
        p = QPainter(pixmap)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        m = 3
        bg = "#546E7A"
        p.setBrush(QColor(bg))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawRoundedRect(m, m, 64 - 2 * m, 64 - 2 * m, 12, 12)
        pen = QPen(QColor("white"))
        pen.setWidthF(2.2)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        cx, cy = 32, 32
        r_outer = 11
        p.drawEllipse(QPointF(cx, cy), r_outer, r_outer)
        p.drawEllipse(QPointF(cx, cy), 4, 4)
        for i in range(6):
            angle = i * 60
            rad = math.radians(angle)
            x1 = cx + r_outer * math.cos(rad)
            y1 = cy + r_outer * math.sin(rad)
            x2 = cx + (r_outer + 6) * math.cos(rad)
            y2 = cy + (r_outer + 6) * math.sin(rad)
            p.drawLine(QPointF(x1, y1), QPointF(x2, y2))
        p.end()
        self.setWindowIcon(QIcon(pixmap))

        layout = QVBoxLayout(self)

        tabs = QTabWidget()
        themes.remove_tab_base_line(tabs)
        tabs.addTab(self._create_https_tab(), "HTTPS")
        tabs.addTab(self._create_connections_tab(), "Connections")
        tabs.addTab(self._create_gateway_tab(), "Gateway")
        tabs.addTab(self._create_settings_tab(), "Settings")
        tabs.addTab(self._create_sendto_tab(), "SendTo")
        layout.addWidget(tabs)

        # OK / Cancel buttons
        button_box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        button_box.accepted.connect(self._on_ok)
        button_box.rejected.connect(self.reject)
        layout.addWidget(button_box)

    def _snapshot(self) -> dict:
        return {
            "https": dict(self._config._data["https"]),
            "connections": dict(self._config._data["connections"]),
            "gateway": dict(self._config._data["gateway"]),
            "settings": dict(self._config._data["settings"]),
            "sendto": list(self._config._data["sendto"]),
        }

    # ── HTTPS Tab ──

    def _create_settings_tab(self) -> QWidget:
        """Settings tab with general options."""
        w = QWidget()
        layout = QVBoxLayout(w)

        self._cl_checkbox = QCheckBox("Auto Adjust Content-Length")
        self._cl_checkbox.setToolTip(
            "When request/response body is modified, automatically update "
            "the Content-Length header to match the actual body size."
        )
        self._cl_checkbox.setChecked(self._config.auto_adjust_content_length)
        layout.addWidget(self._cl_checkbox)

        self._ssl_insecure_cb = QCheckBox("Ignore Server Certificate")
        self._ssl_insecure_cb.setToolTip(
            "When enabled, mitmproxy will not verify SSL/TLS certificates "
            "from upstream servers. Useful for debugging and proxy chaining."
        )
        self._ssl_insecure_cb.setChecked(self._config.ssl_insecure)
        layout.addWidget(self._ssl_insecure_cb)

        current_font_size = self._config.session_list_font_size
        font_row = QHBoxLayout()
        font_row.addWidget(QLabel("Session List Font Size"))
        self._session_font_slider = QSlider(Qt.Orientation.Horizontal)
        self._session_font_slider.setRange(8, 32)
        # PageStep=1 so clicking the groove steps by 1 instead of jumping by
        # the default page step (10), e.g. 10 -> 11 not 10 -> 20.
        self._session_font_slider.setPageStep(1)
        self._session_font_slider.setSingleStep(1)
        self._session_font_slider.setValue(current_font_size)
        self._session_font_spin = QSpinBox()
        self._session_font_spin.setRange(8, 32)
        self._session_font_spin.setValue(current_font_size)
        self._session_font_slider.valueChanged.connect(self._session_font_spin.setValue)
        self._session_font_spin.valueChanged.connect(self._session_font_slider.setValue)
        self._session_font_slider.valueChanged.connect(self.session_list_font_size_changed)
        font_row.addWidget(self._session_font_slider, 1)
        font_row.addWidget(self._session_font_spin)
        layout.addLayout(font_row)

        self._mcp_checkbox = QCheckBox("Enable MCP Server")
        self._mcp_checkbox.setToolTip(
            f"Run the MCP (Model Context Protocol) server on {MCP_URL} so that "
            "MCP clients can list captured sessions and send new requests."
        )
        self._mcp_checkbox.setChecked(self._config.mcp_enabled)
        self._mcp_checkbox.toggled.connect(self.mcp_enabled_changed)
        layout.addWidget(self._mcp_checkbox)

        mcp_row = QHBoxLayout()
        self._mcp_status_btn = QPushButton("MCP Status")
        self._mcp_status_btn.setToolTip(
            "Show the MCP server status and the client configuration snippet."
        )
        self._mcp_status_btn.setEnabled(self._mcp_checkbox.isChecked())
        self._mcp_status_btn.clicked.connect(self.mcp_status_requested)
        self._mcp_checkbox.toggled.connect(self._mcp_status_btn.setEnabled)
        mcp_row.addWidget(self._mcp_status_btn)
        mcp_row.addStretch()
        layout.addLayout(mcp_row)

        layout.addStretch()
        return w

    def _create_sendto_tab(self) -> QWidget:
        """SendTo tab: list of name→proxy-address entries for context-menu forwarding."""
        from PyQt6.QtWidgets import QScrollArea

        w = QWidget()
        outer = QVBoxLayout(w)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        container = QWidget()
        self._sendto_layout = QVBoxLayout(container)
        self._sendto_layout.setContentsMargins(8, 8, 8, 8)
        self._sendto_layout.setSpacing(4)
        scroll.setWidget(container)
        outer.addWidget(scroll)

        self._sendto_rows: list[dict] = []  # each: {"name": QLineEdit, "addr": QLineEdit, "row_widget": QWidget}

        add_btn = QPushButton("＋ Add Row")
        add_btn.clicked.connect(lambda: self._sendto_add_row())
        outer.addWidget(add_btn)

        # Populate from config
        entries = list(self._config.sendto_entries)
        if not entries:
            entries = [{"name": "", "address": ""}]
        for entry in entries:
            self._sendto_add_row(entry.get("name", ""), entry.get("address", ""))

        # At least one row always
        if not self._sendto_rows:
            self._sendto_add_row("", "")

        self._sendto_layout.addStretch()

        return w

    def _sendto_add_row(self, name: str = "", addr: str = "") -> None:
        """Add a SendTo row widget to the layout."""
        from PyQt6.QtWidgets import QSizePolicy

        row_widget = QWidget()
        row_layout = QHBoxLayout(row_widget)
        row_layout.setContentsMargins(0, 2, 0, 2)
        row_layout.setSpacing(4)

        add_btn = QPushButton("＋")
        add_btn.setFixedWidth(28)
        add_btn.setToolTip("Insert row below")
        add_btn.clicked.connect(lambda: self._sendto_insert_row(row_widget))
        row_layout.addWidget(add_btn)

        del_btn = QPushButton("－")
        del_btn.setFixedWidth(28)
        del_btn.setToolTip("Delete this row")
        del_btn.clicked.connect(lambda: self._sendto_delete_row(row_widget))
        row_layout.addWidget(del_btn)

        name_edit = QLineEdit(name)
        name_edit.setPlaceholderText("SendToName")
        name_edit.setFixedWidth(120)  # ~10 English chars
        row_layout.addWidget(name_edit)

        addr_edit = QLineEdit(addr)
        addr_edit.setPlaceholderText("http://127.0.0.1:8888")
        row_layout.addWidget(addr_edit)

        self._sendto_layout.insertWidget(self._sendto_layout.count() - 1, row_widget)
        self._sendto_rows.append({"name": name_edit, "addr": addr_edit, "row_widget": row_widget})
        self._sendto_update_delete_buttons()

    def _sendto_insert_row(self, after_widget: QWidget) -> None:
        """Insert a new empty row after the given row widget."""
        idx = self._sendto_layout.indexOf(after_widget)
        row_data = {"name": QLineEdit(""), "addr": QLineEdit(""), "row_widget": None}
        # Create the row widget
        row_widget = QWidget()
        row_layout = QHBoxLayout(row_widget)
        row_layout.setContentsMargins(0, 2, 0, 2)
        row_layout.setSpacing(4)

        add_btn = QPushButton("＋")
        add_btn.setFixedWidth(28)
        add_btn.clicked.connect(lambda: self._sendto_insert_row(row_widget))
        row_layout.addWidget(add_btn)

        del_btn = QPushButton("－")
        del_btn.setFixedWidth(28)
        del_btn.clicked.connect(lambda: self._sendto_delete_row(row_widget))
        row_layout.addWidget(del_btn)

        name_edit = QLineEdit("")
        name_edit.setPlaceholderText("SendToName")
        name_edit.setFixedWidth(120)
        row_layout.addWidget(name_edit)

        addr_edit = QLineEdit("")
        addr_edit.setPlaceholderText("http://127.0.0.1:8888")
        row_layout.addWidget(addr_edit)

        row_data["name"] = name_edit
        row_data["addr"] = addr_edit
        row_data["row_widget"] = row_widget

        self._sendto_layout.insertWidget(idx + 1, row_widget)
        # Find position in list
        insert_pos = next(
            (i + 1 for i, r in enumerate(self._sendto_rows) if r["row_widget"] is after_widget),
            len(self._sendto_rows),
        )
        self._sendto_rows.insert(insert_pos, row_data)
        self._sendto_update_delete_buttons()

    def _sendto_delete_row(self, row_widget: QWidget) -> None:
        """Delete a SendTo row (but never delete the last row)."""
        if len(self._sendto_rows) <= 1:
            return
        self._sendto_rows = [r for r in self._sendto_rows if r["row_widget"] is not row_widget]
        self._sendto_layout.removeWidget(row_widget)
        row_widget.deleteLater()
        self._sendto_update_delete_buttons()

    def _sendto_update_delete_buttons(self) -> None:
        """Disable delete button on the first row, enable on others."""
        for i, row in enumerate(self._sendto_rows):
            # Second child is the delete button (index 1 in the HBoxLayout)
            hbox = row["row_widget"].layout()
            if hbox and hbox.count() > 1:
                del_btn = hbox.itemAt(1).widget()
                if del_btn:
                    del_btn.setEnabled(len(self._sendto_rows) > 1)

    def _create_https_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        self._decrypt_cb = QCheckBox("Decrypt HTTPS Traffic")
        self._decrypt_cb.setChecked(self._config.decrypt_https)
        self._decrypt_cb.toggled.connect(self._on_decrypt_toggled)
        layout.addWidget(self._decrypt_cb)

        # Cert options group
        self._cert_group = QGroupBox("Certificate Options")
        cert_layout = QVBoxLayout(self._cert_group)

        # Cert path
        cert_file_row = QHBoxLayout()
        cert_file_row.addWidget(QLabel("Certificate File:"))
        self._cert_path_edit = QLineEdit(self._config.cert_path)
        self._cert_path_edit.setPlaceholderText("Path to PEM certificate file")
        cert_file_row.addWidget(self._cert_path_edit)
        browse_btn = QPushButton("...")
        browse_btn.setFixedWidth(32)
        browse_btn.clicked.connect(self._browse_cert)
        cert_file_row.addWidget(browse_btn)
        cert_layout.addLayout(cert_file_row)

        # Generate button
        gen_row = QHBoxLayout()
        gen_row.addStretch()
        gen_btn = QPushButton("Generate New Certificate")
        gen_btn.clicked.connect(self._generate_cert)
        gen_row.addWidget(gen_btn)
        cert_layout.addLayout(gen_row)

        # Passphrase
        pass_row = QFormLayout()
        self._cert_pass_edit = QLineEdit(self._config.cert_passphrase)
        self._cert_pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._cert_pass_edit.setPlaceholderText("Private key passphrase")
        pass_row.addRow("Passphrase:", self._cert_pass_edit)
        cert_layout.addLayout(pass_row)

        layout.addWidget(self._cert_group)

        # Initial visibility
        self._cert_group.setVisible(self._decrypt_cb.isChecked())

        layout.addStretch()
        return w

    def _on_decrypt_toggled(self, checked: bool) -> None:
        self._cert_group.setVisible(checked)
        self._modified = True

    def _browse_cert(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Certificate File", "",
            "Certificate Files (*.p12 *.pfx *.pem *.crt *.key);;PEM Files (*.pem *.crt *.key);;PKCS#12 Files (*.p12 *.pfx);;All Files (*)"
        )
        if path:
            self._cert_path_edit.setText(path)
            self._modified = True

    def _generate_cert(self) -> None:
        """Generate a new self-signed CA certificate (.p12) with public key."""
        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.hazmat.primitives.serialization import pkcs12

            # Ensure certs directory exists
            certs_dir = os.path.join(os.getcwd(), "certs")
            os.makedirs(certs_dir, exist_ok=True)

            # Generate random 8-char filename
            suffix = "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
            cert_filename = f"mitmproxy_{suffix}.p12"
            cert_path = os.path.join(certs_dir, cert_filename)
            pubkey_path = os.path.join(certs_dir, f"mitmproxy_{suffix}_pub.pem")

            # Generate RSA key
            key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )

            # Self-signed CA certificate
            subject = issuer = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
                x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Beijing"),
                x509.NameAttribute(NameOID.LOCALITY_NAME, "Beijing"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "QinQinYo"),
                x509.NameAttribute(NameOID.COMMON_NAME, "QinQinYo"),
            ])

            now = datetime.datetime.utcnow()
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=365 * 100))  # 100 years
                .add_extension(
                    x509.BasicConstraints(ca=True, path_length=None),
                    critical=True,
                )
                .sign(key, hashes.SHA256())
            )

            passphrase = b"QinQinYo"

            # Save as PKCS#12
            p12_data = pkcs12.serialize_key_and_certificates(
                name=b"QinQinYo",
                key=key,
                cert=cert,
                cas=None,
                encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
            )
            with open(cert_path, "wb") as f:
                f.write(p12_data)

            # Save public key as PEM
            pub_key_pem = key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            with open(pubkey_path, "wb") as f:
                f.write(pub_key_pem)

            # Save X.509 certificate in DER format (.cer) so Windows can
            # import it directly into the Trusted Root Certification Authorities store
            cer_filename = f"mitmproxy_{suffix}.cer"
            cer_path = os.path.join(certs_dir, cer_filename)
            with open(cer_path, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.DER))

            # Auto-fill relative path and passphrase
            rel_cert = os.path.relpath(cert_path, os.getcwd())
            rel_pub = os.path.relpath(pubkey_path, os.getcwd())
            rel_cer = os.path.relpath(cer_path, os.getcwd())
            self._cert_path_edit.setText(rel_cert)
            self._cert_pass_edit.setText("QinQinYo")
            self._modified = True

            QMessageBox.information(
                self, "Certificate Generated",
                f"Certificate (.p12):  {rel_cert}\n"
                f"Public Key (.pem):   {rel_pub}\n"
                f"Windows Import (.cer): {rel_cer}\n\n"
                f"Issuer:   QinQinYo\n"
                f"Password: QinQinYo\n"
                f"Validity: 100 years\n\n"
                f"On Windows, double-click the .cer file and install it into "
                f"\"Trusted Root Certification Authorities\" to decrypt HTTPS."
            )
        except Exception as e:
            QMessageBox.warning(
                self, "Generation Failed", f"Failed to generate certificate:\n{e}"
            )

    # ── Connections Tab ──

    def _create_connections_tab(self) -> QWidget:
        w = QWidget()
        layout = QFormLayout(w)

        # Listen IP and port share one row.
        listen_row = QHBoxLayout()
        listen_row.setContentsMargins(0, 0, 0, 0)
        self._listen_host_edit = QLineEdit(self._config.listen_host)
        self._listen_host_edit.setPlaceholderText("127.0.0.1")
        self._listen_host_edit.textChanged.connect(self._mark_modified)
        listen_row.addWidget(self._listen_host_edit, 1)
        listen_row.addWidget(QLabel("Port:"))
        self._listen_port_edit = QLineEdit(str(self._config.listen_port))
        self._listen_port_edit.setPlaceholderText("8080")
        self._listen_port_edit.setFixedWidth(90)
        self._listen_port_edit.textChanged.connect(self._mark_modified)
        listen_row.addWidget(self._listen_port_edit)
        layout.addRow("Listen IP:", listen_row)

        # All HTTP versions share one row.
        http_versions = QGroupBox("Http Versions")
        hv_layout = QHBoxLayout(http_versions)
        hv_layout.setSpacing(16)

        self._http11_cb = QCheckBox("HTTP/1.1")
        self._http11_cb.setChecked(True)
        # HTTP/1.1 is always supported; show it checked but not editable.
        self._http11_cb.setEnabled(False)
        self._http11_cb.setToolTip("HTTP/1.1 is always supported.")
        hv_layout.addWidget(self._http11_cb)

        self._http2_cb = QCheckBox("HTTP/2.0")
        self._http2_cb.setToolTip(
            "Advertise and accept HTTP/2 when negotiating with clients and servers."
        )
        self._http2_cb.setChecked(self._config.http2_enabled)
        hv_layout.addWidget(self._http2_cb)

        self._http3_cb = QCheckBox("HTTP/3.0")
        self._http3_cb.setToolTip(
            "Advertise and accept HTTP/3 (QUIC) when negotiating with clients and servers."
        )
        self._http3_cb.setChecked(self._config.http3_enabled)
        hv_layout.addWidget(self._http3_cb)
        hv_layout.addStretch(1)

        layout.addRow(http_versions)

        alt_group = self._create_alt_protocol_group()
        layout.addRow(alt_group)

        conn_strategy = QGroupBox("Connection Strategy")
        cs_layout = QVBoxLayout(conn_strategy)
        cs_layout.setSpacing(4)

        self._lazy_connections_cb = QCheckBox("Lazy connections")
        self._lazy_connections_cb.setToolTip(
            "Wait until the request rules have run before connecting upstream, so an "
            "Auto Rule that rewrites the URL decides where the connection goes - "
            "including to a host that is unreachable or blocked.\n\n"
            "Turn this off to connect as early as possible (mitmproxy's \"eager\"): "
            "the server's ALPN is mirrored exactly, but a rule can then only "
            "redirect a host that is itself reachable."
        )
        self._lazy_connections_cb.setChecked(self._config.lazy_connections)
        cs_layout.addWidget(self._lazy_connections_cb)

        layout.addRow(conn_strategy)

        layout.addItem(None)
        return w

    def _create_alt_protocol_group(self) -> QGroupBox:
        """Optional second listener speaking SOCKS5/VLESS/VMess/Trojan."""
        group = QGroupBox("Other Protocol Listener")
        form = QFormLayout(group)
        form.setSpacing(6)

        self._alt_enable_cb = QCheckBox("Enable")
        self._alt_enable_cb.setToolTip(
            "Listen for SOCKS5, VLESS, VMess or Trojan on a second address.\n"
            "HTTP/HTTPS is intercepted like any other proxy connection; traffic "
            "that cannot be parsed is listed under Tools -> Socket."
        )
        self._alt_enable_cb.setChecked(self._config.alt_protocol_enabled)
        self._alt_enable_cb.toggled.connect(self._on_alt_enabled_toggled)
        form.addRow(self._alt_enable_cb)

        self._alt_protocol_combo = QComboBox()
        for label, value in (
            ("SOCKS5", "socks5"),
            ("VLESS", "vless"),
            ("VMess", "vmess"),
            ("Trojan", "trojan"),
        ):
            self._alt_protocol_combo.addItem(label, value)
        index = self._alt_protocol_combo.findData(self._config.alt_protocol)
        self._alt_protocol_combo.setCurrentIndex(max(0, index))
        self._alt_protocol_combo.currentIndexChanged.connect(
            self._on_alt_protocol_changed
        )
        form.addRow("Protocol:", self._alt_protocol_combo)

        self._alt_secret_widget = QWidget()
        secret_row = QHBoxLayout(self._alt_secret_widget)
        secret_row.setContentsMargins(0, 0, 0, 0)
        self._alt_secret_edit = QLineEdit(self._config.alt_protocol_secret)
        self._alt_secret_edit.textChanged.connect(self._mark_modified)
        self._alt_secret_gen_btn = QPushButton("Generate")
        self._alt_secret_gen_btn.clicked.connect(self._generate_alt_secret)
        secret_row.addWidget(self._alt_secret_edit, 1)
        secret_row.addWidget(self._alt_secret_gen_btn)
        self._alt_secret_label = QLabel("UUID:")
        form.addRow(self._alt_secret_label, self._alt_secret_widget)

        alt_address_row = QHBoxLayout()
        alt_address_row.setContentsMargins(0, 0, 0, 0)
        self._alt_host_edit = QLineEdit(self._config.alt_protocol_host)
        self._alt_host_edit.setPlaceholderText("127.0.0.1")
        self._alt_host_edit.textChanged.connect(self._mark_modified)
        alt_address_row.addWidget(self._alt_host_edit, 1)
        alt_address_row.addWidget(QLabel("Port:"))
        self._alt_port_edit = QLineEdit(str(self._config.alt_protocol_port))
        self._alt_port_edit.setPlaceholderText("1080")
        self._alt_port_edit.setFixedWidth(90)
        self._alt_port_edit.textChanged.connect(self._mark_modified)
        alt_address_row.addWidget(self._alt_port_edit)
        form.addRow("Listen IP:", alt_address_row)

        link_row = QHBoxLayout()
        link_row.setContentsMargins(0, 0, 0, 0)
        self._alt_link_edit = QLineEdit()
        self._alt_link_edit.setReadOnly(True)
        self._alt_link_edit.setFont(QFont("Consolas", 9))
        self._alt_link_edit.setPlaceholderText(
            "Fill in the UUID/password and a valid port to generate the link"
        )
        self._alt_link_edit.setToolTip(
            "Copy this link into the phone client. It uses a plain TCP "
            "transport (security=none): MitmGUI does not terminate outer "
            "TLS/WebSocket wrappers. When Listen IP is 0.0.0.0, the link "
            "uses this machine's LAN IP."
        )
        self._alt_link_copy_btn = QPushButton("Copy")
        self._alt_link_copy_btn.setToolTip("Copy the share link to the clipboard")
        self._alt_link_copy_btn.clicked.connect(self._copy_alt_link)
        link_row.addWidget(self._alt_link_edit, 1)
        link_row.addWidget(self._alt_link_copy_btn)
        form.addRow("Link:", link_row)

        self._alt_protocol_combo.currentIndexChanged.connect(self._update_alt_link)
        self._alt_host_edit.textChanged.connect(self._update_alt_link)
        self._alt_port_edit.textChanged.connect(self._update_alt_link)
        self._alt_secret_edit.textChanged.connect(self._update_alt_link)

        self._update_alt_protocol_widgets()
        self._update_alt_link()
        return group

    def _mark_modified(self) -> None:
        self._modified = True

    def _on_alt_enabled_toggled(self, checked: bool) -> None:
        self._modified = True
        self._update_alt_protocol_widgets()
        if checked and self._alt_needs_secret() and not self._alt_secret_edit.text():
            self._generate_alt_secret()

    def _on_alt_protocol_changed(self) -> None:
        self._modified = True
        if (
            self._alt_enable_cb.isChecked()
            and self._alt_needs_secret()
            and not self._alt_secret_edit.text()
        ):
            self._generate_alt_secret()
        self._update_alt_protocol_widgets()

    def _alt_needs_secret(self) -> bool:
        return self._alt_protocol_combo.currentData() in ("vless", "vmess", "trojan")

    def _update_alt_protocol_widgets(self) -> None:
        enabled = self._alt_enable_cb.isChecked()
        needs_secret = self._alt_needs_secret()
        self._alt_protocol_combo.setEnabled(enabled)
        self._alt_host_edit.setEnabled(enabled)
        self._alt_port_edit.setEnabled(enabled)
        self._alt_secret_label.setVisible(needs_secret)
        self._alt_secret_widget.setVisible(needs_secret)
        self._alt_secret_edit.setEnabled(enabled)
        self._alt_secret_gen_btn.setEnabled(enabled)
        if needs_secret:
            self._alt_secret_label.setText(
                "Password:" if self._alt_protocol_combo.currentData() == "trojan"
                else "UUID:"
            )
            self._alt_secret_edit.setPlaceholderText(
                "password"
                if self._alt_protocol_combo.currentData() == "trojan"
                else "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
            )

    def _update_alt_link(self) -> None:
        """Refresh the share link shown below the listener settings."""
        link = self._build_alt_link()
        self._alt_link_edit.setText(link)
        self._alt_link_copy_btn.setEnabled(bool(link))

    def _build_alt_link(self) -> str:
        """Build a client share link for the currently selected protocol."""
        protocol = self._alt_protocol_combo.currentData()
        host = self._alt_host_edit.text().strip()
        try:
            port = int(self._alt_port_edit.text())
        except ValueError:
            return ""
        if not host or not (1 <= port <= 65535):
            return ""

        link_host = self._resolve_link_host(host)
        secret = self._alt_secret_edit.text().strip()

        if protocol == "socks5":
            return f"socks5://{link_host}:{port}#MitmGUI"

        if protocol in ("vless", "vmess"):
            try:
                identifier = str(uuid.UUID(secret))
            except ValueError:
                return ""
            if protocol == "vless":
                return (
                    f"vless://{identifier}@{link_host}:{port}"
                    "?encryption=none&security=none&type=tcp#MitmGUI"
                )
            payload = {
                "v": "2",
                "ps": "MitmGUI",
                "add": link_host.strip("[]"),
                "port": str(port),
                "id": identifier,
                "aid": "0",
                "scy": "auto",
                "net": "tcp",
                "type": "none",
                "host": "",
                "path": "",
                "tls": "",
                "sni": "",
            }
            encoded = base64.b64encode(
                json.dumps(payload, separators=(",", ":")).encode("utf-8")
            ).decode("ascii")
            return f"vmess://{encoded}"

        if protocol == "trojan":
            if not secret:
                return ""
            return (
                f"trojan://{quote(secret, safe='')}@{link_host}:{port}"
                "?security=none&type=tcp#MitmGUI"
            )

        return ""

    def _resolve_link_host(self, host: str) -> str:
        """Use the LAN IP for wildcard binds so the link works on a phone."""
        if host in ("0.0.0.0", "::", "[::]"):
            if self._lan_ip is None:
                self._lan_ip = local_ip.get_local_ip() or "127.0.0.1"
            host = self._lan_ip
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return host

    def _copy_alt_link(self) -> None:
        text = self._alt_link_edit.text()
        if not text:
            return
        QApplication.clipboard().setText(text)
        self._alt_link_copy_btn.setText("Copied")
        QTimer.singleShot(1200, self._reset_alt_link_copy_button)

    def _reset_alt_link_copy_button(self) -> None:
        try:
            self._alt_link_copy_btn.setText("Copy")
        except RuntimeError:
            pass  # the dialog was closed in the meantime

    def _generate_alt_secret(self) -> None:
        if self._alt_protocol_combo.currentData() == "trojan":
            self._alt_secret_edit.setText(secrets.token_urlsafe(18))
        else:
            self._alt_secret_edit.setText(str(uuid.uuid4()))

    def _alt_protocol_config(self) -> tuple[str, str, int, str]:
        """Read the alternate listener widgets, with safe fallbacks."""
        protocol = self._alt_protocol_combo.currentData()
        host = self._alt_host_edit.text().strip() or "127.0.0.1"
        try:
            port = int(self._alt_port_edit.text())
        except ValueError:
            port = 1080
        secret = self._alt_secret_edit.text().strip()
        return protocol, host, port, secret

    @staticmethod
    def _hosts_overlap(first: str, second: str) -> bool:
        wildcards = {"", "0.0.0.0", "::", "[::]"}
        if first in wildcards or second in wildcards:
            return True
        return first == second

    # ── Gateway Tab ──

    def _create_gateway_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        gw_mode = self._config.gateway_mode
        self._gw_system_rb = QRadioButton("Use System Proxy")
        self._gw_system_rb.setChecked(gw_mode == "system")
        self._gw_system_rb.toggled.connect(lambda: setattr(self, "_modified", True))
        layout.addWidget(self._gw_system_rb)

        manual_row = QHBoxLayout()
        self._gw_manual_rb = QRadioButton("Manual Proxy:")
        self._gw_manual_rb.setChecked(gw_mode == "manual")
        self._gw_manual_rb.toggled.connect(self._on_manual_toggled)
        manual_row.addWidget(self._gw_manual_rb)
        self._gw_manual_edit = QLineEdit(
            self._config.manual_proxy
            if self._config.manual_proxy != "http://127.0.0.1:8888"
            else ""
        )
        self._gw_manual_edit.setPlaceholderText(
            "http://127.0.0.1:8888 / socks5://127.0.0.1:1080"
        )
        self._gw_manual_edit.textChanged.connect(lambda: setattr(self, "_modified", True))
        self._gw_manual_edit.setEnabled(gw_mode == "manual")
        manual_row.addWidget(self._gw_manual_edit)
        layout.addLayout(manual_row)

        self._gw_none_rb = QRadioButton("No Proxy")
        self._gw_none_rb.setChecked(gw_mode == "no_proxy")
        self._gw_none_rb.toggled.connect(lambda: setattr(self, "_modified", True))
        layout.addWidget(self._gw_none_rb)

        layout.addStretch()
        return w

    def _on_manual_toggled(self, checked: bool) -> None:
        self._gw_manual_edit.setEnabled(checked)
        self._modified = True

    # ── OK / Cancel ──

    def _validate(self) -> list[str]:
        errors = []
        if self._decrypt_cb.isChecked() and not self._cert_path_edit.text().strip():
            errors.append("HTTPS decryption is enabled but no certificate file is selected.")
        else:
            # Validate cert file
            errors.extend(self._validate_cert())
        try:
            port = int(self._listen_port_edit.text())
            if not (1 <= port <= 65535):
                errors.append("Listen port must be between 1 and 65535.")
        except ValueError:
            errors.append("Listen port must be a valid number.")

        if self._alt_enable_cb.isChecked():
            errors.extend(self._validate_alt_protocol())

        if self._gw_manual_rb.isChecked():
            from urllib.parse import urlparse

            proxy = self._gw_manual_edit.text().strip()
            parsed = urlparse(proxy)
            if parsed.scheme.lower() not in ("http", "https", "socks5", "socks5h"):
                errors.append(
                    "Upstream proxy must use http://, https://, socks5://, or socks5h://."
                )
            elif not parsed.hostname or not parsed.port:
                errors.append("Upstream proxy must include a host and port.")
        return errors

    def _validate_alt_protocol(self) -> list[str]:
        """Validate the optional second listener."""
        errors: list[str] = []
        protocol, host, port, secret = self._alt_protocol_config()

        try:
            port = int(self._alt_port_edit.text())
        except ValueError:
            return ["Other protocol listen port must be a valid number."]
        if not (1 <= port <= 65535):
            return ["Other protocol listen port must be between 1 and 65535."]

        try:
            main_port = int(self._listen_port_edit.text())
        except ValueError:
            main_port = None
        main_host = self._listen_host_edit.text().strip() or "127.0.0.1"
        if main_port == port and self._hosts_overlap(main_host, host):
            errors.append(
                "The other protocol listener cannot share the main listener's address."
            )

        if protocol in ("vless", "vmess"):
            try:
                uuid.UUID(secret)
            except ValueError:
                errors.append(f"{protocol.upper()} requires a valid UUID.")
        elif protocol == "trojan" and not secret:
            errors.append("Trojan requires a password.")

        return errors

    def _validate_cert(self) -> list[str]:
        """Validate that the certificate file can be loaded.

        Supports PEM and PKCS#12 (.p12/.pfx) formats, mirroring
        CertStore.add_cert_file().
        """
        cert_path = self._cert_path_edit.text().strip()
        if not cert_path:
            return []
        passphrase = self._cert_pass_edit.text() or None

        errors: list[str] = []
        from pathlib import Path

        path = Path(cert_path)

        if path.suffix.lower() in (".p12", ".pfx"):
            return self._validate_p12(path, passphrase, errors)
        else:
            return self._validate_pem(path, passphrase, errors)

    @staticmethod
    def _validate_p12(path, passphrase: str | None, errors: list[str]) -> list[str]:
        """Validate a PKCS#12 file."""
        from cryptography.hazmat.primitives.serialization import pkcs12

        try:
            raw = path.read_bytes()
            pw = passphrase.encode("utf-8") if passphrase else None
            import warnings
            with warnings.catch_warnings():
                warnings.filterwarnings(
                    "ignore",
                    message=r"PKCS#12 bundle could not be parsed as DER",
                )
                private_key, cert, _ = pkcs12.load_key_and_certificates(raw, pw)
        except FileNotFoundError:
            errors.append(f"Certificate file not found: {path}")
            return errors
        except OSError as e:
            errors.append(f"Cannot read certificate file: {e}")
            return errors
        except ValueError as e:
            msg = str(e).lower()
            if "password" in msg or "bad decrypt" in msg or "mac" in msg:
                errors.append(
                    "Certificate passphrase is incorrect.\n"
                    "Please check the passphrase and try again."
                )
            else:
                errors.append(
                    f'Cannot load PKCS#12 file "{path}":\n\n{e}'
                )
            return errors

        if cert is None:
            errors.append(f'No certificate found in "{path}"')
            return errors
        if private_key is None:
            errors.append(f'No private key found in "{path}"')
            return errors

        return errors  # empty = no errors

    @staticmethod
    def _validate_pem(path, passphrase: str | None, errors: list[str]) -> list[str]:
        """Validate a PEM certificate file (original logic)."""
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.x509 import load_pem_x509_certificate

            raw = path.read_bytes()

            try:
                load_pem_x509_certificate(raw)
            except Exception as e:
                errors.append(
                    f'Invalid certificate format for "{path}":\n'
                    f"No valid X.509 certificate found in PEM file.\n\n"
                    f"Details: {e}"
                )
                return errors

            pw_bytes = passphrase.encode("utf-8") if passphrase else None
            try:
                serialization.load_pem_private_key(raw, password=pw_bytes)
            except TypeError:
                errors.append(
                    "Certificate passphrase is incorrect.\n"
                    "Please check the passphrase and try again."
                )
                return errors
            except ValueError as e:
                msg = str(e).lower()
                if "bad decrypt" in msg or "password" in msg or "passphrase" in msg:
                    errors.append(
                        "Certificate passphrase is incorrect.\n"
                        "Please check the passphrase and try again."
                    )
                    return errors

        except FileNotFoundError:
            errors.append(f"Certificate file not found: {path}")
        except OSError as e:
            errors.append(f"Cannot read certificate file: {e}")

        return errors

    def _on_ok(self) -> None:
        errors = self._validate()
        if errors:
            QMessageBox.warning(self, "Validation Error", "\n".join(errors))
            return

        self._config.decrypt_https = self._decrypt_cb.isChecked()
        self._config.cert_path = self._cert_path_edit.text()
        self._config.cert_passphrase = self._cert_pass_edit.text()
        self._config.listen_host = self._listen_host_edit.text() or "127.0.0.1"
        try:
            self._config.listen_port = int(self._listen_port_edit.text())
        except ValueError:
            self._config.listen_port = 8080

        if self._gw_system_rb.isChecked():
            self._config.gateway_mode = "system"
        elif self._gw_manual_rb.isChecked():
            self._config.gateway_mode = "manual"
            manual_val = self._gw_manual_edit.text().strip()
            self._config.manual_proxy = manual_val or "http://127.0.0.1:8888"
        else:
            self._config.gateway_mode = "no_proxy"

        self._config.auto_adjust_content_length = self._cl_checkbox.isChecked()
        self._config.ssl_insecure = self._ssl_insecure_cb.isChecked()
        self._config.session_list_font_size = self._session_font_spin.value()
        self._config.mcp_enabled = self._mcp_checkbox.isChecked()
        self._config.http2_enabled = self._http2_cb.isChecked()
        self._config.http3_enabled = self._http3_cb.isChecked()
        self._config.lazy_connections = self._lazy_connections_cb.isChecked()

        protocol, alt_host, alt_port, alt_secret = self._alt_protocol_config()
        self._config.alt_protocol_enabled = self._alt_enable_cb.isChecked()
        self._config.alt_protocol = protocol
        self._config.alt_protocol_host = alt_host
        self._config.alt_protocol_port = alt_port
        self._config.alt_protocol_secret = alt_secret

        # SendTo: filter empty rows (name or address blank = empty)
        sendto_entries = []
        for row in self._sendto_rows:
            name = row["name"].text().strip()
            addr = row["addr"].text().strip()
            if name and addr:
                sendto_entries.append({"name": name, "address": addr})
        self._config.sendto_entries = sendto_entries

        self._config.save()
        self.accept()

    def reject(self) -> None:
        self._config._data["settings"] = dict(self._original_data["settings"])
        # The MCP server is started/stopped as soon as the checkbox is
        # toggled, so restore the original state on Cancel.
        self.mcp_enabled_changed.emit(self._config.mcp_enabled)
        super().reject()

    @property
    def was_modified(self) -> bool:
        """Check if any HTTPS/connections settings changed (requires proxy restart)."""
        return self._modified
