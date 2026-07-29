# Port Monitor - Connection & Port Security Tool
# Monitor your active connections, open ports, and detect suspicious activity

import psutil
import socket
from datetime import datetime
from flask import Flask, render_template, jsonify

app = Flask(__name__)

# Suspicious ports list
SUSPICIOUS_PORTS = {
    22: "SSH - Remote access",
    23: "Telnet - Unencrypted remote",
    3389: "RDP - Windows remote desktop",
    5900: "VNC - Remote desktop",
    4444: "Metasploit default",
    6666: "IRC / Malicious",
    1337: "Hacker classic",
    31337: "Elite hacker port"
}

# Suspicious countries (for demo - you can expand)
SUSPICIOUS_COUNTRIES = ["RU", "CN", "KP", "IR"]

def get_connections():
    """Get all active network connections"""
    connections = []
    try:
        for conn in psutil.net_connections():
            if conn.status == 'ESTABLISHED' and conn.raddr:
                connections.append({
                    "local_ip": conn.laddr.ip,
                    "local_port": conn.laddr.port,
                    "remote_ip": conn.raddr.ip,
                    "remote_port": conn.raddr.port,
                    "status": conn.status,
                    "pid": conn.pid,
                    "process": get_process_name(conn.pid)
                })
    except:
        pass
    return connections

def get_process_name(pid):
    """Get process name from PID"""
    try:
        return psutil.Process(pid).name()
    except:
        return "Unknown"

def get_open_ports():
    """Get all listening (open) ports"""
    open_ports = []
    try:
        for conn in psutil.net_connections():
            if conn.status == 'LISTEN' and conn.laddr:
                is_suspicious = conn.laddr.port in SUSPICIOUS_PORTS
                open_ports.append({
                    "port": conn.laddr.port,
                    "type": "TCP",
                    "process": get_process_name(conn.pid),
                    "pid": conn.pid,
                    "suspicious": is_suspicious,
                    "reason": SUSPICIOUS_PORTS.get(conn.laddr.port, "")
                })
    except:
        pass
    return sorted(open_ports, key=lambda x: x["port"])

def check_suspicious(remote_ip):
    """Simple suspicious IP check (private/local IPs are safe)"""
    if remote_ip.startswith("192.168."):
        return False, "Local network"
    if remote_ip.startswith("10."):
        return False, "Local network"
    if remote_ip.startswith("172.16."):
        return False, "Local network"
    if remote_ip == "127.0.0.1":
        return False, "Localhost"
    return True, "External connection"

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/connections')
def api_connections():
    conns = get_connections()
    for c in conns:
        suspicious, reason = check_suspicious(c["remote_ip"])
        c["suspicious"] = suspicious
        c["reason"] = reason
    return jsonify(conns)

@app.route('/api/ports')
def api_ports():
    return jsonify(get_open_ports())

@app.route('/api/status')
def api_status():
    return jsonify({
        "connections": len(get_connections()),
        "open_ports": len(get_open_ports()),
        "timestamp": datetime.now().strftime("%H:%M:%S")
    })

if __name__ == '__main__':
    print("""
╔══════════════════════════════════════╗
║    🛡️ PORT MONITOR                    ║
║    Active Connection Security Tool    ║
║                                       ║
║    🌐 http://127.0.0.1:5000          ║
╚══════════════════════════════════════╝
    """)
    app.run(debug=True, port=5000)