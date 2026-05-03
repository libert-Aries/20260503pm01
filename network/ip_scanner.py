import subprocess
import socket
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Optional, Callable
import ipaddress
import config


class IPScanner:
    def __init__(self):
        self.stop_flag = threading.Event()
        self._arp_cache: Dict[str, str] = {}
        
    def stop(self):
        self.stop_flag.set()
        
    def _get_arp_cache(self) -> Dict[str, str]:
        arp_table = {}
        try:
            if config.OperatingSystem == "Windows":
                result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=5)
                output = result.stdout
            else:
                result = subprocess.run(['arp', '-n'], capture_output=True, text=True, timeout=5)
                output = result.stdout
                
            lines = output.split('\n')
            for line in lines:
                if '(' in line and ')' in line:
                    try:
                        ip_match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', line)
                        mac_match = re.search(r'([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})', line)
                        if ip_match and mac_match:
                            ip = ip_match.group()
                            mac = mac_match.group().replace('-', ':').upper()
                            arp_table[ip] = mac
                    except:
                        continue
        except:
            pass
        return arp_table

    def _is_ip_alive(self, ip: str, timeout: float = 2.0) -> bool:
        if self.stop_flag.is_set():
            return False
            
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                result = s.connect_ex((ip, 135))
                if result == 0:
                    return True
        except:
            pass
            
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                result = s.connect_ex((ip, 445))
                if result == 0:
                    return True
        except:
            pass
            
        try:
            if config.OperatingSystem == "Windows":
                cmd = ['ping', '-n', '1', '-w', str(int(timeout * 1000)), ip]
            else:
                cmd = ['ping', '-c', '1', '-W', str(int(timeout)), ip]
                
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout + 1
            )
            
            if result.returncode == 0:
                return True
                
            output = result.stdout.lower()
            if 'ttl=' in output or 'ttl <' in output:
                return True
        except:
            pass
            
        return False
        
    def _get_device_name(self, ip: str) -> str:
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except:
            return "未知设备"
            
    def _get_mac_address(self, ip: str) -> str:
        if ip in self._arp_cache:
            return self._arp_cache[ip]
            
        self._arp_cache = self._get_arp_cache()
        return self._arp_cache.get(ip, "未知")
        
    def _scan_single_ip(self, ip: str, scan_ports: bool = False, ports: List[int] = None) -> Optional[Dict]:
        if self.stop_flag.is_set():
            return None
            
        if self._is_ip_alive(ip, config.IP_SCAN_TIMEOUT):
            mac = self._get_mac_address(ip)
            device_name = self._get_device_name(ip)
            
            open_ports = []
            if scan_ports and ports:
                port_scanner = PortScanner()
                open_ports = port_scanner.scan_ports(ip, ports, self.stop_flag)
                
            return {
                'ip': ip,
                'mac': mac,
                'device_name': device_name,
                'open_ports': open_ports
            }
        return None
        
    def scan_network(
        self,
        network: str,
        progress_callback: Callable[[int, int], None] = None,
        result_callback: Callable[[Dict], None] = None,
        scan_ports: bool = False,
        ports: List[int] = None
    ) -> List[Dict]:
        self.stop_flag.clear()
        results = []
        
        try:
            network_obj = ipaddress.ip_network(network, strict=False)
            all_ips = [str(ip) for ip in network_obj.hosts()]
            total = len(all_ips)
            
            if total == 0:
                return []
                
            self._arp_cache = self._get_arp_cache()
            
            scanned = 0
            lock = threading.Lock()
            
            def scan_ip(ip):
                nonlocal scanned
                result = self._scan_single_ip(ip, scan_ports, ports)
                
                with lock:
                    scanned += 1
                    if progress_callback:
                        progress_callback(scanned, total)
                        
                if result and result_callback:
                    result_callback(result)
                    
                return result
                
            with ThreadPoolExecutor(max_workers=config.SCAN_THREADS) as executor:
                futures = {executor.submit(scan_ip, ip): ip for ip in all_ips}
                
                for future in as_completed(futures):
                    if self.stop_flag.is_set():
                        break
                        
                    try:
                        result = future.result()
                        if result:
                            results.append(result)
                    except:
                        continue
                        
        except Exception as e:
            print(f"扫描错误: {e}")
            
        return results


def get_local_network() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        
        ip_parts = local_ip.split('.')
        return f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
    except:
        return "192.168.1.0/24"
