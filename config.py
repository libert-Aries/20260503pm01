import os
import platform

OperatingSystem = platform.system()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")

if not os.path.exists(DATA_DIR):
    os.makedirs(DATA_DIR)

DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900, 8000, 8080, 8443, 8888]

SCAN_THREADS = 200
PORT_SCAN_THREADS = 50
PORT_SCAN_TIMEOUT = 0.5
IP_SCAN_TIMEOUT = 1.5

MAX_HISTORY_RECORDS = 50

