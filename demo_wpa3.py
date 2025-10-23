#WPA3 - 802.11

# --- NHAP CAC MODULE ---
import os
from PyQt6.QtWidgets import QHBoxLayout, QMessageBox
import re
import platform
import subprocess
import uuid
import sys

# --- NHAP PYQT6 ---
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout,
    QGroupBox, QLabel, QPushButton, QTextEdit
)
from PyQt6.QtCore import QObject, QThread, pyqtSignal
from PyQt6.QtGui import QTextCursor 

# --- NHAP SCAPY VA GETMAC ---
from getmac import get_mac_address as gma
from scapy.all import (
    RadioTap, Dot11, Dot11Auth, Dot11Elt, Raw,
    wrpcap, conf, get_if_hwaddr
)

# --- CAC HAM LOGIC ---
def normalize_mac(mac):
    if not mac:
        return None
    mac = mac.strip()
    mac = mac.replace('-', ':').lower()
    if re.fullmatch(r'[0-9a-f]{12}', mac):
        mac = ':'.join(mac[i:i+2] for i in range(0, 12, 2))
    return mac

def get_client_mac():
    try:
        m = gma()
        m = normalize_mac(m)
        if m:
            return m
    except Exception:
        pass
    try:
        iface = conf.iface
        m = get_if_hwaddr(iface)
        m = normalize_mac(m)
        if m and not m.startswith("00:00:00:00:00:00"):
            return m
    except Exception:
        pass
    try:
        n = uuid.getnode()
        if (n >> 40) % 2 == 0:
            m = ':'.join(f"{(n >> ele) & 0xff:02x}" for ele in range(40, -1, -8))
            return normalize_mac(m)
    except Exception:
        pass
    return None

def get_router_mac_windows():
    if platform.system() != "Windows":
        raise OSError("BSSID detection is only supported on Windows.")
    try:
        out = subprocess.check_output("netsh wlan show interfaces", shell=True, text=True, stderr=subprocess.DEVNULL)
        match = re.search(r"BSSID\s*:\s*([0-9A-Fa-f:-]{17})", out)
        if match:
            return normalize_mac(match.group(1))
    except Exception:
        pass
    return None

def create_wpa3_sae_commit_like(ap_mac, client_mac, filename="wpa3_sae_commit.pcap"):
    if not ap_mac or not client_mac:
        raise ValueError("Both AP MAC and Client MAC are required.")
    rt = RadioTap()
    dot11 = Dot11(type=0, subtype=11, addr1=ap_mac, addr2=client_mac, addr3=ap_mac)
    auth = Dot11Auth(algo=3, seqnum=1, status=0)
    sae_payload = os.urandom(48)
    sae_elem = Dot11Elt(ID=221, info=b"SAE" + sae_payload)
    pkt = rt / dot11 / auth / sae_elem / Raw(b"")
    wrpcap(filename, pkt)
    try:
        summary = pkt.summary() or "No summary available."
        dump_output = pkt.show(dump=True) or "No dump available."
        return summary, dump_output
    except Exception as e:
        return f"Error summarizing packet: {e}", repr(pkt)

# --- LOP WORKER (DA LUONG) ---
class Worker(QObject):
    log_update = pyqtSignal(str)
    client_mac_update = pyqtSignal(str)
    ap_mac_update = pyqtSignal(str)
    file_update = pyqtSignal(str)
    packet_data = pyqtSignal(str, str)
    finished = pyqtSignal()

    def run(self):
        try:
            self.log_update.emit("--- Starting process ---")
            client_mac = get_client_mac()
            if not client_mac:
                self.log_update.emit("[ERROR] Could not find Client MAC. Check admin privileges.")
                self.client_mac_update.emit("Client MAC: Not Found")
                return
            self.client_mac_update.emit(f"Client MAC: {client_mac}")
            self.log_update.emit(f"Found Client MAC: {client_mac}")

            ap_mac = get_router_mac_windows()
            if not ap_mac:
                self.log_update.emit("[ERROR] Could not find BSSID. Are you connected to Wi-Fi?")
                self.ap_mac_update.emit("BSSID (AP MAC): Not Found")
                return
            self.ap_mac_update.emit(f"BSSID (AP MAC): {ap_mac}")
            self.log_update.emit(f"Found BSSID: {ap_mac}")

            filename = "wpa3_sae_commit.pcap"
            summary, dump = create_wpa3_sae_commit_like(ap_mac, client_mac, filename)
            self.file_update.emit(f"PCAP File: {filename} (Saved!)")
            self.log_update.emit(f"Packet created and saved to {filename}")
            self.packet_data.emit(summary, dump)
            self.log_update.emit("\n--- Process Finished ---")
        except OSError as e:
            self.log_update.emit(f"[ERROR] {e}")
            self.ap_mac_update.emit("BSSID (AP MAC): Windows Only")
        except Exception as e:
            self.log_update.emit(f"[CRITICAL ERROR] {e}")
        finally:
            self.finished.emit()

# --- CUA SO GIAO DIEN CHINH ---
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("WPA3 SAE Packet Generator")
        self.setGeometry(100, 100, 800, 600)
        self.thread = None
        self.worker = None
        self.is_process_finished = False
        self.is_cancelling = False
        self.initUI()

    def initUI(self):
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        control_group = QGroupBox("Controls")
        control_layout = QHBoxLayout()
        self.btn_generate = QPushButton("Start")
        self.btn_generate.clicked.connect(self.handle_main_button_click)
        control_layout.addWidget(self.btn_generate)
        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self.handle_refresh)
        self.btn_refresh.setVisible(False)
        control_layout.addWidget(self.btn_refresh)
        control_layout.setStretch(0, 2)
        control_layout.setStretch(1, 1)
        control_group.setLayout(control_layout)
        main_layout.addWidget(control_group)
        info_group = QGroupBox("System Information")
        info_layout = QVBoxLayout()
        self.lbl_client_mac = QLabel("Client MAC: (not run)")
        self.lbl_ap_mac = QLabel("BSSID (AP MAC): (not run)")
        self.lbl_file = QLabel("PCAP File: (not generated)")
        info_layout.addWidget(self.lbl_client_mac)
        info_layout.addWidget(self.lbl_ap_mac)
        info_layout.addWidget(self.lbl_file)
        info_group.setLayout(info_layout)
        main_layout.addWidget(info_group)
        dump_group = QGroupBox("Log and Packet Dump")
        dump_layout = QVBoxLayout()
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        dump_layout.addWidget(self.log_text)
        dump_group.setLayout(dump_layout)
        main_layout.addWidget(dump_group)
        main_layout.setStretchFactor(dump_group, 1)

    def handle_main_button_click(self):
        if self.is_process_finished:
            self.finish_application()
        else:
            self.start_generation()

    def start_generation(self):
        self.btn_refresh.setVisible(True)
        self.is_cancelling = False
        self.is_process_finished = False
        self.log_text.clear()
        self.btn_generate.setEnabled(False)
        self.thread = QThread()
        self.worker = Worker()
        self.worker.moveToThread(self.thread)
        self.worker.log_update.connect(self.update_log)
        self.worker.client_mac_update.connect(self.lbl_client_mac.setText)
        self.worker.ap_mac_update.connect(self.lbl_ap_mac.setText)
        self.worker.file_update.connect(self.lbl_file.setText)
        self.worker.packet_data.connect(self.update_packet_data)
        self.worker.finished.connect(self.thread.quit)
        self.worker.finished.connect(self.worker.deleteLater)
        self.thread.finished.connect(self.thread.deleteLater)
        self.thread.finished.connect(self.on_thread_finished)
        self.thread.started.connect(self.worker.run)
        self.thread.start()
    
    def _append_text_and_preserve_scroll(self, text):
        scrollbar = self.log_text.verticalScrollBar()
        old_value = scrollbar.value()
        self.log_text.moveCursor(QTextCursor.MoveOperation.End)
        self.log_text.insertPlainText(text)
        scrollbar.setValue(old_value)

    def update_log(self, message):
        self._append_text_and_preserve_scroll(message + "\n")

    def update_packet_data(self, summary, dump):
        packet_info = (
            "\n--- PACKET SUMMARY ---\n"
            f"{summary}\n"
            "\n--- PACKET DUMP ---\n"
            f"{dump}\n"
        )
        self._append_text_and_preserve_scroll(packet_info)

    def on_thread_finished(self):
        if not self.is_cancelling:
            self.is_process_finished = True
            self.btn_generate.setEnabled(True)
            self.btn_generate.setText("Finish")
        self.thread = None
        self.worker = None

    def finish_application(self):
        QApplication.quit()

    def reset_ui_to_initial_state(self):
        self.lbl_client_mac.setText("Client MAC: (not run)")
        self.lbl_ap_mac.setText("BSSID (AP MAC): (not run)")
        self.lbl_file.setText("PCAP File: (not generated)")
        self.log_text.clear()
        self.is_process_finished = False
        self.btn_generate.setText("Start")
        self.btn_generate.setEnabled(True)
        self.btn_refresh.setVisible(False)

    def handle_refresh(self):
        if self.is_process_finished:
            self.start_generation()
        else:
            if self.thread and self.thread.isRunning():
                self.is_cancelling = True
                self.thread.quit()
                self.thread.wait()
                self.update_log("\n[INFO] Quá trình đã bị hủy bởi người dùng.")
            self.reset_ui_to_initial_state()

# --- MA DINH DANG (STYLESHEET QSS) ---
stylesheet = """
    QWidget { background-color: #C5C5C5; color: #111111; font-size: 12pt; }
    QMainWindow { background-color: #B0B0B0; }
    QGroupBox { border: 1px solid #AAAAAA; border-radius: 5px; margin-top: 12px; }
    QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; padding: 0 5px 0 5px; left: 10px; }
    QPushButton { background-color: #B0B0B0; border: 1px solid #AAAAAA; padding: 5px 10px; border-radius: 4px; color: #111111; }
    QPushButton:hover { background-color: #BBBBBB; }
    QPushButton:pressed { background-color: #A0A0A0; }
    QPushButton:disabled { background-color: #9E9E9E; color: #C0C0C0; }
    QTextEdit { background-color: #E8E8E8; border: 1px solid #AAAAAA; border-radius: 4px; color: #111111; }
    QLabel { color: #222222; }
"""

# --- THUC THI CHINH ---
if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyleSheet(stylesheet)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())