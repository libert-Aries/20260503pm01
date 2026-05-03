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
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer, QObject
from PyQt5.QtGui import QFont

import config
from network.ip_scanner import IPScanner, get_local_network, parse_network_input
from network.port_scanner import PortScanner
from utils.data_storage import DataStorage


class IPScanWorker(QThread):
    progress_signal = pyqtSignal(int, int, str)
    found_signal = pyqtSignal(str)
    finished_signal = pyqtSignal(list)
    error_signal = pyqtSignal(str)
    stopped_signal = pyqtSignal()
    
    def __init__(self, network: str, scanner: IPScanner):
        super().__init__()
        self.network = network
        self.scanner = scanner
        
    def run(self):
        try:
            def progress_callback(current, total):
                self.progress_signal.emit(current, total, "ip")
                
            def found_callback(ip):
                self.found_signal.emit(ip)
                
            alive_ips = self.scanner.scan_ips_alive(
                network=self.network,
                progress_callback=progress_callback
            )
            
            if self.scanner.is_ip_scan_stopped():
                self.stopped_signal.emit()
            else:
                self.finished_signal.emit(alive_ips)
                
        except Exception as e:
            self.error_signal.emit(str(e))


class InfoScanWorker(QThread):
    progress_signal = pyqtSignal(int, int, str)
    result_signal = pyqtSignal(dict)
    finished_signal = pyqtSignal(list, float)
    error_signal = pyqtSignal(str)
    stopped_signal = pyqtSignal()
    
    def __init__(self, ips: List[str], scan_ports: bool, ports: List[int], scanner: IPScanner):
        super().__init__()
        self.ips = ips
        self.scan_ports = scan_ports
        self.ports = ports
        self.scanner = scanner
        self.start_time = 0
        
    def run(self):
        try:
            self.start_time = time.time()
            
            def progress_callback(current, total):
                self.progress_signal.emit(current, total, "info")
                
            def result_callback(result):
                self.result_signal.emit(result)
                
            results = self.scanner.scan_ips_info(
                ips=self.ips,
                progress_callback=progress_callback,
                result_callback=result_callback,
                scan_ports=self.scan_ports,
                ports=self.ports
            )
            
            elapsed_time = time.time() - self.start_time
            
            if self.scanner.is_port_scan_stopped():
                self.stopped_signal.emit()
            else:
                self.finished_signal.emit(results, elapsed_time)
                
        except Exception as e:
            self.error_signal.emit(str(e))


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
        
        info_label = QLabel(f"最多保留 {config.MAX_HISTORY_RECORDS} 条历史记录，超出自动删除旧记录")
        info_label.setStyleSheet("color: gray; font-size: 11px;")
        layout.addWidget(info_label)
        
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
        self.setWindowTitle("局域网IP扫描工具 v2.0")
        self.setMinimumSize(1050, 750)
        
        self.scan_results: List[Dict] = []
        self.ip_scan_worker: IPScanWorker = None
        self.info_scan_worker: InfoScanWorker = None
        
        self.scanner = IPScanner()
        self.data_storage = DataStorage()
        self.port_scanner = PortScanner()
        
        self._ip_scan_start_time = 0
        self._total_elapsed_time = 0
        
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
        self.network_input.setPlaceholderText("例如: 192.168.1.0/24 或 192.168.1.1-192.168.1.100")
        network_layout.addWidget(self.network_input)
        
        self.auto_detect_btn = QPushButton("自动检测")
        self.auto_detect_btn.setToolTip("自动检测本机所在网段")
        network_layout.addWidget(self.auto_detect_btn)
        
        input_layout.addLayout(network_layout)
        
        options_layout = QHBoxLayout()
        
        self.scan_ports_cb = QCheckBox("同时扫描端口")
        self.scan_ports_cb.setChecked(False)
        options_layout.addWidget(self.scan_ports_cb)
        
        ports_label = QLabel("端口范围:")
        options_layout.addWidget(ports_label)
        
        self.ports_combo = QComboBox()
        self.ports_combo.addItems([
            "常用服务端口 (21,22,80,443,3389等)",
            "全部常用端口 (24个)",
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
        
        ip_progress_layout = QHBoxLayout()
        self.ip_stage_label = QLabel("阶段1: IP存活检测")
        self.ip_stage_label.setMinimumWidth(120)
        ip_progress_layout.addWidget(self.ip_stage_label)
        
        self.ip_progress_bar = QProgressBar()
        self.ip_progress_bar.setMinimum(0)
        self.ip_progress_bar.setMaximum(100)
        self.ip_progress_bar.setValue(0)
        ip_progress_layout.addWidget(self.ip_progress_bar)
        
        self.ip_progress_label = QLabel("0/0 个IP")
        self.ip_progress_label.setMinimumWidth(80)
        ip_progress_layout.addWidget(self.ip_progress_label)
        
        progress_layout.addLayout(ip_progress_layout)
        
        info_progress_layout = QHBoxLayout()
        self.info_stage_label = QLabel("阶段2: 详细信息获取")
        self.info_stage_label.setMinimumWidth(120)
        info_progress_layout.addWidget(self.info_stage_label)
        
        self.info_progress_bar = QProgressBar()
        self.info_progress_bar.setMinimum(0)
        self.info_progress_bar.setMaximum(100)
        self.info_progress_bar.setValue(0)
        info_progress_layout.addWidget(self.info_progress_bar)
        
        self.info_progress_label = QLabel("0/0 台主机")
        self.info_progress_label.setMinimumWidth(80)
        info_progress_layout.addWidget(self.info_progress_label)
        
        progress_layout.addLayout(info_progress_layout)
        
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
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Fixed)
        self.results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Fixed)
        self.results_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Fixed)
        self.results_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.results_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.results_table.setColumnWidth(0, 50)
        self.results_table.setColumnWidth(1, 120)
        self.results_table.setColumnWidth(2, 140)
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
        self.ports_combo.currentIndexChanged.connect(self._on_ports_combo_changed)
        
    def _on_scan_ports_changed(self, state):
        enabled = state == Qt.Checked
        self.ports_combo.setEnabled(enabled)
        is_custom = enabled and self.ports_combo.currentIndex() == 2
        self.custom_ports_label.setEnabled(is_custom)
        self.custom_ports_input.setEnabled(is_custom)
        
    def _on_ports_combo_changed(self, index):
        if not self.scan_ports_cb.isChecked():
            return
            
        is_custom = index == 2
        self.custom_ports_label.setEnabled(is_custom)
        self.custom_ports_input.setEnabled(is_custom)
        
    def _auto_detect_network(self):
        network = get_local_network()
        self.network_input.setText(network)
        
    def _validate_network(self, network_str: str) -> bool:
        ips = parse_network_input(network_str)
        return len(ips) > 0
            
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
            QMessageBox.warning(self, "提示", "网段格式不正确，请输入正确的网段\n例如: 192.168.1.0/24 或 192.168.1.1-192.168.1.100")
            return
            
        self._clear_results()
        self._reset_progress_bars()
        
        self.ports_to_scan = self._get_ports_to_scan()
        self.scan_ports_flag = len(self.ports_to_scan) > 0
        self.current_network = network
        
        self._start_ip_scan()
        
    def _reset_progress_bars(self):
        self.ip_progress_bar.setValue(0)
        self.info_progress_bar.setValue(0)
        self.ip_progress_label.setText("0/0 个IP")
        self.info_progress_label.setText("0/0 台主机")
        
    def _start_ip_scan(self):
        self._ip_scan_start_time = time.time()
        
        self.ip_scan_worker = IPScanWorker(
            network=self.current_network,
            scanner=self.scanner
        )
        
        self.ip_scan_worker.progress_signal.connect(self._on_ip_progress)
        self.ip_scan_worker.found_signal.connect(self._on_ip_found)
        self.ip_scan_worker.finished_signal.connect(self._on_ip_scan_finished)
        self.ip_scan_worker.error_signal.connect(self._on_scan_error)
        self.ip_scan_worker.stopped_signal.connect(self._on_ip_scan_stopped)
        
        self.ip_scan_worker.start()
        
        self._set_scanning_ui(True)
        
        self.status_label.setText("阶段1: 正在检测存活IP...")
        self.status_label.setStyleSheet("color: blue;")
        
    def _start_info_scan(self, alive_ips: List[str]):
        if not alive_ips:
            self._scan_finished_cleanup()
            self.status_label.setText("扫描完成，未发现在线主机")
            self.status_label.setStyleSheet("color: gray;")
            return
            
        self.info_scan_worker = InfoScanWorker(
            ips=alive_ips,
            scan_ports=self.scan_ports_flag,
            ports=self.ports_to_scan,
            scanner=self.scanner
        )
        
        self.info_scan_worker.progress_signal.connect(self._on_info_progress)
        self.info_scan_worker.result_signal.connect(self._on_result)
        self.info_scan_worker.finished_signal.connect(self._on_info_scan_finished)
        self.info_scan_worker.error_signal.connect(self._on_scan_error)
        self.info_scan_worker.stopped_signal.connect(self._on_info_scan_stopped)
        
        self.info_scan_worker.start()
        
        if self.scan_ports_flag:
            self.status_label.setText("阶段2: 正在获取设备信息并扫描端口...")
        else:
            self.status_label.setText("阶段2: 正在获取设备信息...")
        self.status_label.setStyleSheet("color: blue;")
        
    def _set_scanning_ui(self, scanning: bool):
        self.scan_btn.setEnabled(not scanning)
        self.stop_btn.setEnabled(scanning)
        self.scan_ports_cb.setEnabled(not scanning)
        self.auto_detect_btn.setEnabled(not scanning)
        self.network_input.setEnabled(not scanning)
        self.export_btn.setEnabled(False)
        
    def _stop_scan(self):
        if self.ip_scan_worker and self.ip_scan_worker.isRunning():
            self.scanner.stop_ip_scan()
            
        if self.info_scan_worker and self.info_scan_worker.isRunning():
            self.scanner.stop_port_scan()
            
        self.status_label.setText("正在停止...")
        self.status_label.setStyleSheet("color: orange;")
        
    def _scan_finished_cleanup(self):
        self._set_scanning_ui(False)
        
        if self.scan_results:
            self.export_btn.setEnabled(True)
            
    def _on_ip_progress(self, current: int, total: int, stage: str):
        if total > 0:
            percentage = int((current / total) * 100)
            self.ip_progress_bar.setValue(percentage)
            self.ip_progress_label.setText(f"{current}/{total} 个IP")
            
            elapsed = time.time() - self._ip_scan_start_time
            self.time_label.setText(f"耗时: {elapsed:.2f}秒")
            
    def _on_ip_found(self, ip: str):
        pass
        
    def _on_ip_scan_finished(self, alive_ips: List[str]):
        self.ip_progress_bar.setValue(100)
        self.found_label.setText(f"发现: {len(alive_ips)}台主机")
        
        if alive_ips:
            self._start_info_scan(alive_ips)
        else:
            self._scan_finished_cleanup()
            self.status_label.setText("扫描完成，未发现在线主机")
            self.status_label.setStyleSheet("color: gray;")
            
    def _on_ip_scan_stopped(self):
        self._scan_finished_cleanup()
        self.status_label.setText("IP扫描已停止")
        self.status_label.setStyleSheet("color: orange;")
        
    def _on_info_progress(self, current: int, total: int, stage: str):
        if total > 0:
            percentage = int((current / total) * 100)
            self.info_progress_bar.setValue(percentage)
            self.info_progress_label.setText(f"{current}/{total} 台主机")
            
    def _on_result(self, result: Dict):
        self._add_result_to_table(result)
        self.scan_results.append(result)
        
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
        
    def _on_info_scan_finished(self, results: List[Dict], elapsed_time: float):
        self._scan_finished_cleanup()
        
        total_elapsed = time.time() - self._ip_scan_start_time
        self.time_label.setText(f"总耗时: {total_elapsed:.2f}秒")
        self._total_elapsed_time = total_elapsed
        
        if self.scan_results:
            self.status_label.setText(f"扫描完成，共发现 {len(self.scan_results)} 台主机")
            self.status_label.setStyleSheet("color: green;")
            
            try:
                self.data_storage.save_scan_history(self.scan_results, self.current_network)
            except Exception as e:
                print(f"保存历史记录失败: {e}")
        else:
            self.status_label.setText("扫描完成，未发现在线主机")
            self.status_label.setStyleSheet("color: gray;")
            
    def _on_info_scan_stopped(self):
        self._scan_finished_cleanup()
        
        total_elapsed = time.time() - self._ip_scan_start_time
        self.time_label.setText(f"已耗时: {total_elapsed:.2f}秒")
        
        self.status_label.setText("扫描已停止，部分结果已获取")
        self.status_label.setStyleSheet("color: orange;")
        
        if self.scan_results:
            try:
                self.data_storage.save_scan_history(self.scan_results, self.current_network)
            except:
                pass
                
    def _on_scan_error(self, error_msg: str):
        self._scan_finished_cleanup()
        self.status_label.setText("扫描出错")
        self.status_label.setStyleSheet("color: red;")
        QMessageBox.critical(self, "错误", f"扫描过程中发生错误:\n{error_msg}")
        
    def _clear_results(self):
        self.scan_results.clear()
        self.results_table.setRowCount(0)
        self._reset_progress_bars()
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
