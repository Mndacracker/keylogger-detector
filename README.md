# Keylogger Detector

A Python-based defensive security tool that scans a Linux system for signs of keylogger activity.

## Features
- Scans all running processes for suspicious keylogger behaviour
- Checks suspicious file locations and extensions
- Monitors for unauthorized input device access
- Checks startup/persistence locations
- Generates a full threat report

## Usage
```bash
python3 keylogger_detector.py
```

## Requirements
```bash
pip install psutil
```

## Note on False Positives
Legitimate system processes like `gsd-keyboard` (GNOME keyboard settings) may trigger alerts.
Always investigate findings manually before taking action.

## Legal Disclaimer
For educational and authorized use only.

## Author
Massi Nori
