# 🛡️ Port Monitor

A real-time network connection monitoring tool built with Python and Flask.

**Purpose:** Monitor active network connections, detect open ports, and identify suspicious activity on your computer.

## ✨ Features

- 🔌 **Live connection monitoring** — See all active network connections in real-time
- 📡 **Open port detection** — List all listening ports on your system
- ⚠️ **Suspicious alerts** — Flags connections to/from external IPs
- 🎯 **Process identification** — Shows which process owns each connection
- 🔄 **Auto-refresh** — Updates every 5 seconds

## 🛠️ Tech Stack

| Technology | Purpose |
|------------|---------|
| **Python** | Core logic |
| **Flask** | Web interface |
| **psutil** | System/network monitoring |
| **HTML/CSS/JS** | Frontend UI |

## 🚀 Quick Start

```bash
# Install dependencies
pip install flask psutil

# Run the application
python app.py
