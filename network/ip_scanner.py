import subprocess
import socket
import re
import threading
import struct
import ctypes
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Optional, Callable, Tuple
import ipaddress
import config


class WindowsARP:
    def __init__(self):
        self._ip_hlp = None
        self._send_arp = None
        
    def _init_api(self):
        if self._send_arp is not None:
            return True
            
        try:
            self._ip_hlp = ctypes.windll.Iphlpapi
            self._send_arp = self._ip_hlp.SendARP
            self._send_arp.argtypes = [
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_ulong),
                ctypes.POINTER(ctypes.c_ulong)
            ]
            self._send_arp.restype = ctypes.c_uint32
            return True
        except:
            return False
            
    def get_mac_by_sendarp(self, ip_str: str) -> Optional[str]:
        if config.OperatingSystem != "Windows":
            return None
            
        if not self._init_api():
            return None
            
        try:
            ip_parts = [int(x) for x in ip_str.split('.')]
            ip_addr = (ip_parts[3] << 24) | (ip_parts[2] << 16) | (ip_parts[1] << 8) | ip_parts[0]
            
            mac_addr = ctypes.c_ulong(0)
            mac_len = ctypes.c_ulong(6)
            
            result = self._send_arp(
                ctypes.c_uint32(ip_addr),
                ctypes.c_uint32(0),
                ctypes.byref(mac_addr),
                ctypes.byref(mac_len)
            )
            
            if result == 0 and mac_len.value >= 6:
                mac_bytes = struct.pack('<L', mac_addr.value)
                if mac_len.value >= 6:
                    mac = "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}".format(
                        mac_bytes[0], mac_bytes[1], mac_bytes[2],
                        mac_bytes[3], mac_bytes[4] if len(mac_bytes) > 4 else 0,
                        mac_bytes[5] if len(mac_bytes) > 5 else 0
                    )
                    return mac
        except:
            pass
            
        return None


_windows_arp_instance = None
_windows_arp_lock = threading.Lock()


def get_windows_arp():
    global _windows_arp_instance
    if _windows_arp_instance is None:
        with _windows_arp_lock:
            if _windows_arp_instance is None:
                _windows_arp_instance = WindowsARP()
    return _windows_arp_instance


def ip_range_to_list(start_ip: str, end_ip: str) -> List[str]:
    try:
        start = int(ipaddress.ip_address(start_ip))
        end = int(ipaddress.ip_address(end_ip))
        
        if start > end:
            start, end = end, start
            
        ips = []
        for ip_int in range(start, end + 1):
            ips.append(str(ipaddress.ip_address(ip_int)))
        return ips
    except:
        return []


def parse_network_input(network_str: str) -> List[str]:
    network_str = network_str.strip()
    
    if '-' in network_str and '/' not in network_str:
        parts = network_str.split('-')
        if len(parts) == 2:
            start_ip = parts[0].strip()
            end_ip = parts[1].strip()
            return ip_range_to_list(start_ip, end_ip)
    
    try:
        network_obj = ipaddress.ip_network(network_str, strict=False)
        return [str(ip) for ip in network_obj.hosts()]
    except ValueError:
        try:
            ip = ipaddress.ip_address(network_str)
            return [str(ip)]
        except:
            pass
    
    return []


class NetBIOSResolver:
    def __init__(self):
        self.timeout = 1.0
        
    def get_hostname(self, ip: str) -> Optional[str]:
        if config.OperatingSystem != "Windows":
            return self._nbtscan_linux(ip)
        return self._nbtscan_windows(ip)
        
    def _nbtscan_windows(self, ip: str) -> Optional[str]:
        try:
            result = subprocess.run(
                ['nbtstat', '-A', ip],
                capture_output=True,
                text=True,
                timeout=3
            )
            
            lines = result.stdout.split('\n')
            for line in lines:
                if '<00>' in line and 'UNIQUE' in line:
                    parts = line.strip().split()
                    if len(parts) >= 1:
                        name = parts[0].strip()
                        if name and name != '..__MSBROWSE__':
                            return name
        except:
            pass
        return None
        
    def _nbtscan_linux(self, ip: str) -> Optional[str]:
        try:
            result = subprocess.run(
                ['nmblookup', '-A', ip],
                capture_output=True,
                text=True,
                timeout=3
            )
            
            lines = result.stdout.split('\n')
            for line in lines:
                if '<00>' in line and '-' not in line:
                    match = re.search(r'(\S+)\s+<00>', line)
                    if match:
                        return match.group(1)
        except:
            pass
        return None


class DeviceNameResolver:
    def __init__(self):
        self._netbios = NetBIOSResolver()
        self._cache: Dict[str, str] = {}
        self._lock = threading.Lock()
        
    def resolve(self, ip: str) -> str:
        with self._lock:
            if ip in self._cache:
                return self._cache[ip]
        
        name = self._dns_reverse(ip)
        if name and name != ip:
            with self._lock:
                self._cache[ip] = name
            return name
        
        name = self._netbios_lookup(ip)
        if name:
            with self._lock:
                self._cache[ip] = name
            return name
        
        with self._lock:
            self._cache[ip] = "未知设备"
        return "未知设备"
        
    def _dns_reverse(self, ip: str) -> Optional[str]:
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            if hostname and hostname != ip:
                return hostname
        except:
            pass
        return None
        
    def _netbios_lookup(self, ip: str) -> Optional[str]:
        return self._netbios.get_hostname(ip)


class ARPCache:
    def __init__(self):
        self._cache: Dict[str, str] = {}
        self._lock = threading.Lock()
        self._windows_arp = get_windows_arp()
        
    def refresh(self):
        with self._lock:
            self._cache = self._get_arp_table()
            
    def get_mac(self, ip: str, force_refresh: bool = False) -> str:
        with self._lock:
            if force_refresh or ip not in self._cache:
                if config.OperatingSystem == "Windows":
                    mac = self._windows_arp.get_mac_by_sendarp(ip)
                    if mac:
                        self._cache[ip] = mac
                        return mac
                
                if not self._cache:
                    self._cache = self._get_arp_table()
        
        return self._cache.get(ip, "未知")
        
    def _get_arp_table(self) -> Dict[str, str]:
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


class IPScanner:
    def __init__(self):
        self._ip_stop_flag = threading.Event()
        self._port_stop_flag = threading.Event()
        self._arp_cache = ARPCache()
        self._name_resolver = DeviceNameResolver()
        self._port_scanner = PortScanner()
        
    def stop_ip_scan(self):
        self._ip_stop_flag.set()
        
    def stop_port_scan(self):
        self._port_stop_flag.set()
        
    def stop_all(self):
        self._ip_stop_flag.set()
        self._port_stop_flag.set()
        
    def is_ip_scan_stopped(self) -> bool:
        return self._ip_stop_flag.is_set()
        
    def is_port_scan_stopped(self) -> bool:
        return self._port_stop_flag.is_set()

    def _ping_check(self, ip: str, timeout: float) -> bool:
        if self._ip_stop_flag.is_set():
            return False
            
        try:
            if config.OperatingSystem == "Windows":
                cmd = ['ping', '-n', '1', '-w', str(int(timeout * 1000)), ip]
            else:
                cmd = ['ping', '-c', '1', '-W', str(int(timeout)), ip]
                
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout + 0.5
            )
            
            if result.returncode == 0:
                return True
                
            output = result.stdout.lower()
            if 'ttl=' in output:
                return True
        except:
            pass
            
        return False
        
    def _tcp_check(self, ip: str, port: int, timeout: float) -> bool:
        if self._ip_stop_flag.is_set():
            return False
            
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                result = s.connect_ex((ip, port))
                return result == 0
        except:
            return False
        
    def _is_ip_alive(self, ip: str, timeout: float = 1.5) -> bool:
        if self._ip_stop_flag.is_set():
            return False
            
        if self._tcp_check(ip, 445, timeout * 0.5):
            return True
            
        if self._tcp_check(ip, 135, timeout * 0.5):
            return True
            
        if self._ping_check(ip, timeout):
            return True
            
        if self._tcp_check(ip, 80, timeout * 0.5):
            return True
            
        if self._tcp_check(ip, 443, timeout * 0.5):
            return True
            
        return False

    def _scan_single_ip_for_alive(self, ip: str) -> Tuple[str, bool]:
        is_alive = self._is_ip_alive(ip, config.IP_SCAN_TIMEOUT)
        return (ip, is_alive)

    def scan_ips_alive(
        self,
        network: str,
        progress_callback: Callable[[int, int], None] = None,
    ) -> List[str]:
        self._ip_stop_flag.clear()
        
        all_ips = parse_network_input(network)
        
        if not all_ips:
            return []
            
        total = len(all_ips)
        alive_ips = []
        scanned = 0
        lock = threading.Lock()
        
        def scan_ip(ip):
            nonlocal scanned
            ip, is_alive = self._scan_single_ip_for_alive(ip)
            
            with lock:
                scanned += 1
                if progress_callback:
                    progress_callback(scanned, total)
                    
            return (ip, is_alive)
            
        with ThreadPoolExecutor(max_workers=config.SCAN_THREADS) as executor:
            futures = {executor.submit(scan_ip, ip): ip for ip in all_ips}
            
            for future in as_completed(futures):
                if self._ip_stop_flag.is_set():
                    break
                    
                try:
                    ip, is_alive = future.result()
                    if is_alive:
                        alive_ips.append(ip)
                except:
                    continue
                    
        self._arp_cache.refresh()
        
        return alive_ips
        
    def scan_single_ip_info(
        self,
        ip: str,
        scan_ports: bool = False,
        ports: List[int] = None
    ) -> Dict:
        mac = self._arp_cache.get_mac(ip, force_refresh=True)
        
        device_name = self._name_resolver.resolve(ip)
        
        open_ports = []
        if scan_ports and ports:
            open_ports = self._port_scanner.scan_ports(
                ip, ports, self._port_stop_flag, config.PORT_SCAN_TIMEOUT
            )
            
        return {
            'ip': ip,
            'mac': mac,
            'device_name': device_name,
            'open_ports': open_ports
        }
        
    def scan_ips_info(
        self,
        ips: List[str],
        progress_callback: Callable[[int, int], None] = None,
        result_callback: Callable[[Dict], None] = None,
        scan_ports: bool = False,
        ports: List[int] = None
    ) -> List[Dict]:
        self._port_stop_flag.clear()
        
        if not ips:
            return []
            
        total = len(ips)
        results = []
        scanned = 0
        lock = threading.Lock()
        
        def scan_info(ip):
            nonlocal scanned
            result = self.scan_single_ip_info(ip, scan_ports, ports)
            
            with lock:
                scanned += 1
                if progress_callback:
                    progress_callback(scanned, total)
                    
            if result and result_callback:
                result_callback(result)
                
            return result
            
        port_threads = config.PORT_SCAN_THREADS if scan_ports else config.SCAN_THREADS
        
        with ThreadPoolExecutor(max_workers=port_threads) as executor:
            futures = {executor.submit(scan_info, ip): ip for ip in ips}
            
            for future in as_completed(futures):
                if self._port_stop_flag.is_set():
                    break
                    
                try:
                    result = future.result()
                    if result:
                        results.append(result)
                except:
                    continue
                    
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
