import os
import sys
import psutil
from datetime import datetime

SUSPICIOUS_KEYWORDS = [
    "keylog", "keygrab", "keyspy", "keystroke",
    "keyboard", "inputcapture", "logkeys", "xspy",
    "xinput", "pykeylogger", "klog"
]

SUSPICIOUS_PATHS = [
    "/tmp", "/var/tmp", "/dev/shm",
    "/etc/init.d", "/etc/cron.d",
    os.path.expanduser("~/.config/autostart")
]

SUSPICIOUS_EXTENSIONS = [".log", ".dat", ".kl", ".klg"]

def check_processes():
    print("\n[*] Scanning running processes...")
    threats = []
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
        try:
            name = proc.info['name'].lower() if proc.info['name'] else ''
            cmdline = ' '.join(proc.info['cmdline']).lower() if proc.info['cmdline'] else ''
            exe = proc.info['exe'].lower() if proc.info['exe'] else ''

            for keyword in SUSPICIOUS_KEYWORDS:
                if keyword in name or keyword in cmdline or keyword in exe:
                    threats.append({
                        'type': 'Suspicious Process',
                        'detail': f"PID {proc.info['pid']} — {proc.info['name']} ({exe})",
                        'severity': 'HIGH'
                    })
                    print(f"  [!] SUSPICIOUS PROCESS: PID {proc.info['pid']} — {proc.info['name']}")
                    break
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    if not threats:
        print("  [+] No suspicious processes found")
    return threats

def check_suspicious_files():
    print("\n[*] Scanning suspicious file locations...")
    threats = []
    for path in SUSPICIOUS_PATHS:
        if not os.path.exists(path):
            continue
        try:
            for fname in os.listdir(path):
                fpath = os.path.join(path, fname)
                name_lower = fname.lower()
                for keyword in SUSPICIOUS_KEYWORDS:
                    if keyword in name_lower:
                        threats.append({
                            'type': 'Suspicious File',
                            'detail': fpath,
                            'severity': 'MEDIUM'
                        })
                        print(f"  [!] SUSPICIOUS FILE: {fpath}")
                        break
                for ext in SUSPICIOUS_EXTENSIONS:
                    if name_lower.endswith(ext):
                        threats.append({
                            'type': 'Suspicious File Extension',
                            'detail': fpath,
                            'severity': 'MEDIUM'
                        })
                        print(f"  [!] SUSPICIOUS EXTENSION: {fpath}")
                        break
        except PermissionError:
            pass

    if not threats:
        print("  [+] No suspicious files found")
    return threats

def check_input_devices():
    print("\n[*] Checking input device access...")
    threats = []
    input_dir = "/dev/input"
    if not os.path.exists(input_dir):
        print("  [!] /dev/input not accessible")
        return threats

    try:
        for proc in psutil.process_iter(['pid', 'name', 'open_files']):
            try:
                files = proc.info['open_files']
                if files:
                    for f in files:
                        if input_dir in f.path:
                            threats.append({
                                'type': 'Input Device Access',
                                'detail': f"PID {proc.info['pid']} — {proc.info['name']} accessing {f.path}",
                                'severity': 'HIGH'
                            })
                            print(f"  [!] INPUT ACCESS: PID {proc.info['pid']} — {proc.info['name']} → {f.path}")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    except Exception as e:
        print(f"  [!] Error checking input devices: {e}")

    if not threats:
        print("  [+] No unauthorized input device access found")
    return threats

def check_startup_persistence():
    print("\n[*] Checking startup/persistence locations...")
    threats = []
    startup_paths = [
        "/etc/init.d",
        "/etc/cron.d",
        "/etc/crontab",
        os.path.expanduser("~/.bashrc"),
        os.path.expanduser("~/.profile"),
        os.path.expanduser("~/.config/autostart")
    ]

    for path in startup_paths:
        if not os.path.exists(path):
            continue
        try:
            if os.path.isfile(path):
                with open(path, 'r', errors='ignore') as f:
                    content = f.read().lower()
                for keyword in SUSPICIOUS_KEYWORDS:
                    if keyword in content:
                        threats.append({
                            'type': 'Persistence Detected',
                            'detail': f"Keyword '{keyword}' found in {path}",
                            'severity': 'CRITICAL'
                        })
                        print(f"  [!] PERSISTENCE: '{keyword}' found in {path}")
            elif os.path.isdir(path):
                for fname in os.listdir(path):
                    fpath = os.path.join(path, fname)
                    for keyword in SUSPICIOUS_KEYWORDS:
                        if keyword in fname.lower():
                            threats.append({
                                'type': 'Persistence Detected',
                                'detail': fpath,
                                'severity': 'CRITICAL'
                            })
                            print(f"  [!] PERSISTENCE: {fpath}")
        except (PermissionError, Exception):
            pass

    if not threats:
        print("  [+] No persistence mechanisms found")
    return threats

def generate_report(all_threats):
    print(f"\n{'='*55}")
    print(f"  KEYLOGGER DETECTION REPORT")
    print(f"  Scanned: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*55}")

    if not all_threats:
        print("  [+] CLEAN — No keylogger threats detected")
    else:
        print(f"  [!] {len(all_threats)} THREAT(S) FOUND\n")
        for t in all_threats:
            print(f"  Severity : {t['severity']}")
            print(f"  Type     : {t['type']}")
            print(f"  Detail   : {t['detail']}")
            print()

    print(f"{'='*55}\n")

if __name__ == "__main__":
    print(f"\n{'='*55}")
    print(f"  Keylogger Detector — by Massi Nori")
    print(f"  Starting scan...")
    print(f"{'='*55}")

    all_threats = []
    all_threats += check_processes()
    all_threats += check_suspicious_files()
    all_threats += check_input_devices()
    all_threats += check_startup_persistence()

    generate_report(all_threats)
