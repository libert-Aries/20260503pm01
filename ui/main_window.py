import sys
import time
import ipaddress
from typing import List, Dict
from datetime import datetime

from PyQt5.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QTableWidget,
    QTableWidgetItem, QProgressBar, QCheckBox, QGroupBox,
    QMessageBox, QFileDialog, QHeaderView, QSplitter, QFrame,
    QComboBox, QSpinBox, QTabWidget
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt5.QtGui import QFont

import config
from network.ip_scanner import IPScanner, get_local_network
from network.port_scanner import PortScanner
from utils.data_storage import DataStorage


class ScanWorker(QThread):
    progress_signal = pyqtSignal(int, int)
    result_signal = pyqtSignal(dict)
    finished_signal = pyqtSignal(list, float)
    error_signal = pyqtSignal(str)
    
    def __init__(self, network: str, scan_ports: bool = False, ports: List[int] = None):
        super().__init__()
        self.network = network
        self.scan_ports = scan_ports
        self.ports = ports or config.DEFAULT_PORTS
        self.scanner = IPScanner()
        self.start_time = 0
        
    def run(self):
        try:
            self.start_time = time.time()
            
            results = self.scanner.scan_network(
                network=self.network,
                progress_callback=self.on_progress,
                result_callback=self.on_result,
                scan_ports=self.scan_ports,
                ports=self.ports
            )
            
            elapsed_time = time.time() - self.start_time
            self.finished_signal.emit(results, elapsed_time)
            
        except Exception as e:
            self.error_signal.emit(str(e))
            
    def stop(self):
        self.scanner.stop()
        
    def on_progress(self, current: int, total: int):
        self.progress_signal.emit(current, total)
        
    def on_result(self, result: Dict):
        self.result_signal.emit(result)


class HistoryTab(QWidget):
    load_history_signal = pyqtSignal(list)
    
    def __init__(self, data_storage: DataStorage, parent=None):
        super().__init__(parent)
        self.data_storage = data_storage
        self._setup_ui()
        self._load_history()
        
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        
        control_layout = QHBoxLayout()
        self.refresh_btn = QPushButton("刷新历史记录")
        self.refresh_btn.clicked.connect(self._load_history)
        control_layout.addWidget(self.refresh_btn)
        control_layout.addStretch()
        layout.addLayout(control_layout)
        
        self.history_table = QTableWidget()
        self.history_table.setColumnCount(4)
        self.history_table.setHorizontalHeaderLabels([
            "扫描时间", "网段", "主机数量", "文件名"
        ])
        self.history_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.history_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.history_table.setSelectionMode(QTableWidget.SingleSelection)
        self.history_table.doubleClicked.connect(self._on_history_double_clicked)
        layout.addWidget(self.history_table)
        
        button_layout = QHBoxLayout()
        self.load_btn = QPushButton("加载选中记录")
        self.load_btn.clicked.connect(self._load_selected_history)
        button_layout.addWidget(self.load_btn)
        button_layout.addStretch()
        layout.addLayout(button_layout)
        
    def _load_history(self):
        self.history_table.setRowCount(0)
        history_list = self.data_storage.load_scan_history()
        
        for history in history_list:
            row = self.history_table.rowCount()
            self.history_table.insertRow(row)
            
            self.history_table.setItem(row, 0, QTableWidgetItem(history.get('scan_time', '')))
            self.history_table.setItem(row, 1, QTableWidgetItem(history.get('network', '')))
            self.history_table.setItem(row, 2, QTableWidgetItem(str(history.get('total_hosts', 0))))
            self.history_table.setItem(row, 3, QTableWidgetItem(history.get('filename', '')))
            
    def _on_history_double_clicked(self, index):
        self._load_selected_history()
        
    def _load_selected_history(self):
        current_row = self.history_table.currentRow()
        if current_row < 0:
            QMessageBox.warning(self, "提示", "请先选择一条历史记录")
            return
            
        filename_item = self.history_table.item(current_row, 3)
        if not filename_item:
            return
            
        filename = filename_item.text()
        try:
            data = self.data_storage.load_history_file(filename)
            hosts = data.get('hosts', [])
            self.load_history_signal.emit(hosts)
        except Exception as e:
            QMessageBox.critical(self, "错误", f"加载历史记录失败: {str(e)}")


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("局域网IP扫描工具")
        self.setMinimumSize(1000, 700)
        
        self.scan_results: List[Dict] = []
        self.scan_worker: ScanWorker = None
        self.data_storage = DataStorage()
        self.port_scanner = PortScanner()
        
        self._setup_ui()
        self._connect_signals()
        
        self._auto_detect_network()
        
    def _setup_ui(self):
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        main_layout = QVBoxLayout(central_widget)
        main_layout.setSpacing(10)
        main_layout.setContentsMargins(10, 10, 10, 10)
        
        input_group = QGroupBox("扫描设置")
        input_layout = QVBoxLayout(input_group)
        
        network_layout = QHBoxLayout()
        network_label = QLabel("目标网段:")
        network_label.setMinimumWidth(70)
        network_layout.addWidget(network_label)
        
        self.network_input = QLineEdit()
        self.network_input.setPlaceholderText("例如: 192.168.1.0/24 或 192.168.1.1-192.168.1.255")
        network_layout.addWidget(self.network_input)
        
        self.auto_detect_btn = QPushButton("自动检测")
        self.auto_detect_btn.setToolTip("自动检测本机所在网段")
        network_layout.addWidget(self.auto_detect_btn)
        
        input_layout.addLayout(network_layout)
        
        options_layout = QHBoxLayout()
        
        self.scan_ports_cb = QCheckBox("同时扫描端口")
        self.scan_ports_cb.setChecked(False)
        options_layout.addWidget(self.scan_ports_cb)
        
        ports_label = QLabel("常用端口:")
        options_layout.addWidget(ports_label)
        
        self.ports_combo = QComboBox()
        self.ports_combo.addItems([
            "常用服务端口 (21,22,80,443,3389等)",
            "全部常用端口",
            "自定义端口"
        ])
        self.ports_combo.setEnabled(False)
        options_layout.addWidget(self.ports_combo)
        
        self.custom_ports_label = QLabel("自定义:")
        self.custom_ports_label.setEnabled(False)
        options_layout.addWidget(self.custom_ports_label)
        
        self.custom_ports_input = QLineEdit()
        self.custom_ports_input.setPlaceholderText("例如: 21,22,80,8080")
        self.custom_ports_input.setEnabled(False)
        self.custom_ports_input.setMaximumWidth(150)
        options_layout.addWidget(self.custom_ports_input)
        
        options_layout.addStretch()
        
        input_layout.addLayout(options_layout)
        
        button_layout = QHBoxLayout()
        self.scan_btn = QPushButton("开始扫描")
        self.scan_btn.setMinimumHeight(40)
        self.scan_btn.setStyleSheet("font-size: 14px; font-weight: bold;")
        button_layout.addWidget(self.scan_btn)
        
        self.stop_btn = QPushButton("停止扫描")
        self.stop_btn.setEnabled(False)
        self.stop_btn.setMinimumHeight(40)
        button_layout.addWidget(self.stop_btn)
        
        button_layout.addStretch()
        
        self.export_btn = QPushButton("导出结果")
        self.export_btn.setEnabled(False)
        button_layout.addWidget(self.export_btn)
        
        self.clear_btn = QPushButton("清空结果")
        button_layout.addWidget(self.clear_btn)
        
        input_layout.addLayout(button_layout)
        
        main_layout.addWidget(input_group)
        
        progress_group = QGroupBox("扫描进度")
        progress_layout = QVBoxLayout(progress_group)
        
        self.progress_bar = QProgressBar()
        self.progress_bar.setMinimum(0)
        self.progress_bar.setMaximum(100)
        self.progress_bar.setValue(0)
        progress_layout.addWidget(self.progress_bar)
        
        status_layout = QHBoxLayout()
        self.status_label = QLabel("就绪")
        self.status_label.setStyleSheet("color: gray;")
        status_layout.addWidget(self.status_label)
        
        status_layout.addStretch()
        
        self.time_label = QLabel("耗时: 0.00秒")
        status_layout.addWidget(self.time_label)
        
        self.found_label = QLabel("发现: 0台主机")
        status_layout.addWidget(self.found_label)
        
        progress_layout.addLayout(status_layout)
        
        main_layout.addWidget(progress_group)
        
        self.tab_widget = QTabWidget()
        
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(5)
        self.results_table.setHorizontalHeaderLabels([
            "序号", "IP地址", "MAC地址", "设备名", "开放端口"
        ])
        self.results_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.results_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.results_table.setAlternatingRowColors(True)
        self.tab_widget.addTab(self.results_table, "扫描结果")
        
        self.history_tab = HistoryTab(self.data_storage)
        self.history_tab.load_history_signal.connect(self._load_history_results)
        self.tab_widget.addTab(self.history_tab, "历史记录")
        
        main_layout.addWidget(self.tab_widget, stretch=1)
        
    def _connect_signals(self):
        self.scan_btn.clicked.connect(self._start_scan)
        self.stop_btn.clicked.connect(self._stop_scan)
        self.auto_detect_btn.clicked.connect(self._auto_detect_network)
        self.clear_btn.clicked.connect(self._clear_results)
        self.export_btn.clicked.connect(self._export_results)
        
        self.scan_ports_cb.stateChanged.connect(self._on_scan_ports_changed)
        
    def _on_scan_ports_changed(self, state):
        enabled = state == Qt.Checked
        self.ports_combo.setEnabled(enabled)
        self.custom_ports_label.setEnabled(enabled and self.ports_combo.currentIndex() == 2)
        self.custom_ports_input.setEnabled(enabled and self.ports_combo.currentIndex() == 2)
        
    def _auto_detect_network(self):
        network = get_local_network()
        self.network_input.setText(network)
        
    def _validate_network(self, network_str: str) -> bool:
        try:
            ipaddress.ip_network(network_str, strict=False)
            return True
        except ValueError:
            if '-' in network_str:
                parts = network_str.split('-')
                if len(parts) == 2:
                    try:
                        ipaddress.ip_address(parts[0].strip())
                        ipaddress.ip_address(parts[1].strip())
                        return True
                    except:
                        pass
            return False
            
    def _get_ports_to_scan(self) -> List[int]:
        if not self.scan_ports_cb.isChecked():
            return []
            
        index = self.ports_combo.currentIndex()
        if index == 0:
            return [21, 22, 23, 80, 443, 445, 3306, 3389, 8080]
        elif index == 1:
            return config.DEFAULT_PORTS
        else:
            port_str = self.custom_ports_input.text().strip()
            if not port_str:
                return []
            ports = []
            for p in port_str.split(','):
                try:
                    port = int(p.strip())
                    if 1 <= port <= 65535:
                        ports.append(port)
                except:
                    pass
            return ports
            
    def _start_scan(self):
        network = self.network_input.text().strip()
        
        if not network:
            QMessageBox.warning(self, "提示", "请输入目标网段")
            return
            
        if not self._validate_network(network):
            QMessageBox.warning(self, "提示", "网段格式不正确，请输入正确的网段\n例如: 192.168.1.0/24 或 192.168.1.1-192.168.1.255")
            return
            
        self._clear_results()
        
        ports_to_scan = self._get_ports_to_scan()
        scan_ports = len(ports_to_scan) > 0
        
        self.scan_worker = ScanWorker(
            network=network,
            scan_ports=scan_ports,
            ports=ports_to_scan
        )
        
        self.scan_worker.progress_signal.connect(self._on_progress)
        self.scan_worker.result_signal.connect(self._on_result)
        self.scan_worker.finished_signal.connect(self._on_scan_finished)
        self.scan_worker.error_signal.connect(self._on_scan_error)
        
        self.scan_worker.start()
        
        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.scan_ports_cb.setEnabled(False)
        self.auto_detect_btn.setEnabled(False)
        self.network_input.setEnabled(False)
        self.export_btn.setEnabled(False)
        
        self.status_label.setText("正在扫描...")
        self.status_label.setStyleSheet("color: blue;")
        
    def _stop_scan(self):
        if self.scan_worker and self.scan_worker.isRunning():
            self.scan_worker.stop()
            self.scan_worker.wait(3000)
            
        self._scan_finished_cleanup()
        self.status_label.setText("扫描已停止")
        self.status_label.setStyleSheet("color: orange;")
        
    def _scan_finished_cleanup(self):
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.scan_ports_cb.setEnabled(True)
        self.auto_detect_btn.setEnabled(True)
        self.network_input.setEnabled(True)
        
        if self.scan_results:
            self.export_btn.setEnabled(True)
            
    def _on_progress(self, current: int, total: int):
        if total > 0:
            percentage = int((current / total) * 100)
            self.progress_bar.setValue(percentage)
            self.status_label.setText(f"扫描中... {current}/{total}")
            
    def _on_result(self, result: Dict):
        self._add_result_to_table(result)
        self.scan_results.append(result)
        self.found_label.setText(f"发现: {len(self.scan_results)}台主机")
        
    def _add_result_to_table(self, result: Dict, row: int = None):
        if row is None:
            row = self.results_table.rowCount()
            self.results_table.insertRow(row)
            
        self.results_table.setItem(row, 0, QTableWidgetItem(str(row + 1)))
        self.results_table.setItem(row, 1, QTableWidgetItem(result.get('ip', '')))
        self.results_table.setItem(row, 2, QTableWidgetItem(result.get('mac', '')))
        self.results_table.setItem(row, 3, QTableWidgetItem(result.get('device_name', '')))
        
        open_ports = result.get('open_ports', [])
        ports_str = self.port_scanner.format_ports_info(open_ports)
        self.results_table.setItem(row, 4, QTableWidgetItem(ports_str))
        
    def _on_scan_finished(self, results: List[Dict], elapsed_time: float):
        self._scan_finished_cleanup()
        
        self.time_label.setText(f"耗时: {elapsed_time:.2f}秒")
        
        if results:
            self.status_label.setText(f"扫描完成，共发现 {len(results)} 台主机")
            self.status_label.setStyleSheet("color: green;")
            
            try:
                network = self.network_input.text().strip()
                self.data_storage.save_scan_history(results, network)
            except Exception as e:
                print(f"保存历史记录失败: {e}")
        else:
            self.status_label.setText("扫描完成，未发现在线主机")
            self.status_label.setStyleSheet("color: gray;")
            
    def _on_scan_error(self, error_msg: str):
        self._scan_finished_cleanup()
        self.status_label.setText("扫描出错")
        self.status_label.setStyleSheet("color: red;")
        QMessageBox.critical(self, "错误", f"扫描过程中发生错误:\n{error_msg}")
        
    def _clear_results(self):
        self.scan_results.clear()
        self.results_table.setRowCount(0)
        self.progress_bar.setValue(0)
        self.time_label.setText("耗时: 0.00秒")
        self.found_label.setText("发现: 0台主机")
        self.status_label.setText("就绪")
        self.status_label.setStyleSheet("color: gray;")
        self.export_btn.setEnabled(False)
        
    def _load_history_results(self, hosts: List[Dict]):
        self._clear_results()
        
        for host in hosts:
            self._add_result_to_table(host)
            self.scan_results.append(host)
            
        self.found_label.setText(f"发现: {len(self.scan_results)}台主机")
        self.export_btn.setEnabled(True)
        self.tab_widget.setCurrentIndex(0)
        
    def _export_results(self):
        if not self.scan_results:
            QMessageBox.warning(self, "提示", "没有可导出的结果")
            return
            
        filepath, selected_filter = QFileDialog.getSaveFileName(
            self,
            "导出扫描结果",
            f"scan_result_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
            "文本文件 (*.txt);;CSV文件 (*.csv);;JSON文件 (*.json)"
        )
        
        if not filepath:
            return
            
        try:
            if selected_filter == "文本文件 (*.txt)":
                if not filepath.endswith('.txt'):
                    filepath += '.txt'
                saved_path = self.data_storage.export_to_text(self.scan_results, filepath)
            elif selected_filter == "CSV文件 (*.csv)":
                if not filepath.endswith('.csv'):
                    filepath += '.csv'
                saved_path = self.data_storage.export_to_csv(self.scan_results, filepath)
            else:
                if not filepath.endswith('.json'):
                    filepath += '.json'
                saved_path = self.data_storage.export_to_json(self.scan_results, filepath)
                
            QMessageBox.information(
                self,
                "导出成功",
                f"结果已导出到:\n{saved_path}"
            )
            
        except Exception as e:
            QMessageBox.critical(self, "导出失败", f"导出结果失败:\n{str(e)}")
