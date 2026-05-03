import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Optional
import config


class PortScanner:
    def __init__(self):
        self.port_descriptions = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            111: 'RPC',
            135: 'RPC',
            139: 'NetBIOS',
            143: 'IMAP',
            443: 'HTTPS',
            445: 'SMB',
            993: 'IMAPS',
            995: 'POP3S',
            1723: 'PPTP',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5900: 'VNC',
            8000: 'HTTP-Alt',
            8080: 'HTTP-Proxy',
            8443: 'HTTPS-Alt',
            8888: 'HTTP-Alt'
        }
        
    def _scan_port(self, ip: str, port: int, timeout: float, stop_flag: threading.Event) -> Optional[int]:
        if stop_flag.is_set():
            return None
            
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    return port
        except:
            pass
        return None
        
    def scan_ports(
        self,
        ip: str,
        ports: List[int],
        stop_flag: threading.Event = None,
        timeout: float = None
    ) -> List[int]:
        if stop_flag is None:
            stop_flag = threading.Event()
            
        if timeout is None:
            timeout = config.PORT_SCAN_TIMEOUT
            
        open_ports = []
        
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(self._scan_port, ip, port, timeout, stop_flag): port for port in ports}
            
            for future in as_completed(futures):
                if stop_flag.is_set():
                    break
                    
                try:
                    port = future.result()
                    if port is not None:
                        open_ports.append(port)
                except:
                    continue
                    
        return sorted(open_ports)
        
    def get_port_description(self, port: int) -> str:
        return self.port_descriptions.get(port, '未知服务')
        
    def format_ports_info(self, ports: List[int]) -> str:
        if not ports:
            return "无开放端口"
            
        port_info = []
        for port in ports:
            desc = self.get_port_description(port)
            port_info.append(f"{port}({desc})")
            
        return ", ".join(port_info)
