import os
import json
import csv
from datetime import datetime
from typing import List, Dict, Any
import config


def scan_result_to_dict(result: Dict) -> Dict:
    return {
        'ip': result.get('ip', ''),
        'mac': result.get('mac', ''),
        'device_name': result.get('device_name', ''),
        'open_ports': result.get('open_ports', [])
    }


def dict_to_scan_result(data: Dict) -> Dict:
    return {
        'ip': data.get('ip', ''),
        'mac': data.get('mac', ''),
        'device_name': data.get('device_name', ''),
        'open_ports': data.get('open_ports', [])
    }


class DataStorage:
    def __init__(self):
        self.scan_history_dir = os.path.join(config.DATA_DIR, "history")
        if not os.path.exists(self.scan_history_dir):
            os.makedirs(self.scan_history_dir)
            
        self.max_records = config.MAX_HISTORY_RECORDS
        
    def _generate_filename(self, prefix: str, extension: str) -> str:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return f"{prefix}_{timestamp}.{extension}"
        
    def _cleanup_old_history(self):
        try:
            if not os.path.exists(self.scan_history_dir):
                return
                
            files = []
            for filename in os.listdir(self.scan_history_dir):
                if filename.endswith('.json') and filename.startswith('scan_history_'):
                    filepath = os.path.join(self.scan_history_dir, filename)
                    try:
                        mtime = os.path.getmtime(filepath)
                        files.append((filepath, filename, mtime))
                    except:
                        continue
                        
            if len(files) <= self.max_records:
                return
                
            files.sort(key=lambda x: x[2], reverse=True)
            
            for filepath, filename, _ in files[self.max_records:]:
                try:
                    os.remove(filepath)
                except:
                    pass
                    
        except Exception as e:
            print(f"清理历史记录失败: {e}")
        
    def export_to_text(self, results: List[Dict], filepath: str = None) -> str:
        if filepath is None:
            filename = self._generate_filename("scan_result", "txt")
            filepath = os.path.join(config.DATA_DIR, filename)
            
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write("=" * 80 + "\n")
                f.write(f"局域网IP扫描结果\n")
                f.write(f"扫描时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"发现主机数: {len(results)}\n")
                f.write("=" * 80 + "\n\n")
                
                for i, result in enumerate(results, 1):
                    f.write(f"[{i}] IP地址: {result.get('ip', '未知')}\n")
                    f.write(f"    MAC地址: {result.get('mac', '未知')}\n")
                    f.write(f"    设备名: {result.get('device_name', '未知')}\n")
                    open_ports = result.get('open_ports', [])
                    if open_ports:
                        f.write(f"    开放端口: {', '.join(map(str, open_ports))}\n")
                    else:
                        f.write(f"    开放端口: 无\n")
                    f.write("-" * 60 + "\n")
                    
            return filepath
        except Exception as e:
            raise Exception(f"导出文本失败: {str(e)}")
            
    def export_to_csv(self, results: List[Dict], filepath: str = None) -> str:
        if filepath is None:
            filename = self._generate_filename("scan_result", "csv")
            filepath = os.path.join(config.DATA_DIR, filename)
            
        try:
            with open(filepath, 'w', encoding='utf-8-sig', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['序号', 'IP地址', 'MAC地址', '设备名', '开放端口'])
                
                for i, result in enumerate(results, 1):
                    open_ports = result.get('open_ports', [])
                    ports_str = ', '.join(map(str, open_ports)) if open_ports else ''
                    writer.writerow([
                        i,
                        result.get('ip', ''),
                        result.get('mac', ''),
                        result.get('device_name', ''),
                        ports_str
                    ])
                    
            return filepath
        except Exception as e:
            raise Exception(f"导出CSV失败: {str(e)}")
            
    def export_to_json(self, results: List[Dict], filepath: str = None) -> str:
        if filepath is None:
            filename = self._generate_filename("scan_result", "json")
            filepath = os.path.join(config.DATA_DIR, filename)
            
        try:
            data = {
                'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'total_hosts': len(results),
                'hosts': [scan_result_to_dict(r) for r in results]
            }
            
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                
            return filepath
        except Exception as e:
            raise Exception(f"导出JSON失败: {str(e)}")
            
    def save_scan_history(self, results: List[Dict], network: str) -> str:
        self._cleanup_old_history()
        
        filename = self._generate_filename("scan_history", "json")
        filepath = os.path.join(self.scan_history_dir, filename)
        
        try:
            data = {
                'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'network': network,
                'total_hosts': len(results),
                'hosts': [scan_result_to_dict(r) for r in results]
            }
            
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                
            return filepath
        except Exception as e:
            raise Exception(f"保存历史记录失败: {str(e)}")
            
    def load_scan_history(self) -> List[Dict]:
        history_list = []
        
        try:
            if not os.path.exists(self.scan_history_dir):
                return history_list
                
            files = [f for f in os.listdir(self.scan_history_dir) if f.endswith('.json')]
            files.sort(reverse=True)
            
            for filename in files[:self.max_records]:
                filepath = os.path.join(self.scan_history_dir, filename)
                try:
                    with open(filepath, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        data['filename'] = filename
                        history_list.append(data)
                except:
                    continue
                    
        except Exception as e:
            print(f"加载历史记录失败: {str(e)}")
            
        return history_list
        
    def load_history_file(self, filename: str) -> Dict:
        filepath = os.path.join(self.scan_history_dir, filename)
        
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            raise Exception(f"加载历史文件失败: {str(e)}")
