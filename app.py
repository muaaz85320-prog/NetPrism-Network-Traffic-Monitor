from flask import Flask, render_template, jsonify, request
from flask_cors import CORS
import threading
import time
import json
import random
import datetime
import os

app = Flask(__name__)
CORS(app)

# ─── Global State ────────────────────────────────────────────────
monitoring_active = False
packets = []
packet_lock = threading.Lock()
capture_thread = None
start_time = None

# Port → Service mapping
PORT_SERVICE_MAP = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 161: "SNMP",
    443: "HTTPS", 465: "SMTPS", 587: "SMTP", 993: "IMAPS",
    995: "POP3S", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

def port_to_service(port):
    return PORT_SERVICE_MAP.get(port, f"Port-{port}")


# ─── Live Capture (Scapy) ─────────────────────────────────────────
def try_live_capture():
    """Attempt real packet capture with scapy. Returns True if started."""
    try:
        from scapy.all import sniff, IP, TCP, UDP, ICMP

        def packet_callback(pkt):
            if not monitoring_active:
                return
            if IP not in pkt:
                return

            proto = "OTHER"
            src_port = 0
            dst_port = 0

            if TCP in pkt:
                proto = "TCP"
                src_port = pkt[TCP].sport
                dst_port = pkt[TCP].dport
            elif UDP in pkt:
                proto = "UDP"
                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport
            elif ICMP in pkt:
                proto = "ICMP"

            svc = port_to_service(dst_port) if dst_port else "N/A"

            record = {
                "id": len(packets) + 1,
                "time": datetime.datetime.now().strftime("%H:%M:%S"),
                "src_ip": pkt[IP].src,
                "dst_ip": pkt[IP].dst,
                "protocol": proto,
                "packet_size": len(pkt),
                "src_port": src_port,
                "dst_port": dst_port,
                "service": svc,
                "live": True,
            }
            with packet_lock:
                packets.append(record)

        sniff(prn=packet_callback, store=False, stop_filter=lambda x: not monitoring_active)
        return True
    except Exception as e:
        print(f"[Live capture unavailable] {e}")
        return False


# ─── Simulated Capture (Fallback) ────────────────────────────────
SAMPLE_IPS = [
    "192.168.1.1", "192.168.1.5", "192.168.1.100",
    "10.0.0.1", "10.0.0.55", "172.16.0.1",
    "8.8.8.8", "8.8.4.4", "1.1.1.1",
    "142.250.180.46", "20.190.128.1", "151.101.1.140",
    "104.21.30.1", "172.217.14.206", "93.184.216.34",
]
SAMPLE_PROTOCOLS = ["TCP", "UDP", "ICMP"]

# Weighted ports so HTTP/HTTPS are common
COMMON_PORTS = [
    80, 80, 80, 443, 443, 443,        # HTTP / HTTPS (frequent)
    53, 53,                            # DNS
    22, 25, 110, 143,                  # SSH, SMTP, POP3, IMAP
    3306, 8080, 8443, 587, 993,
]

def simulate_capture():
    """Generate realistic-looking simulated packets."""
    global packets
    counter = 1
    while monitoring_active:
        proto = random.choice(SAMPLE_PROTOCOLS)
        if proto == "ICMP":
            dst_port = 0
            src_port = 0
        else:
            dst_port = random.choice(COMMON_PORTS)
            src_port = random.randint(1024, 65535)

        svc = port_to_service(dst_port) if dst_port else "ICMP"

        record = {
            "id": counter,
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "src_ip": random.choice(SAMPLE_IPS),
            "dst_ip": random.choice(SAMPLE_IPS),
            "protocol": proto,
            "packet_size": random.randint(40, 1500),
            "src_port": src_port,
            "dst_port": dst_port,
            "service": svc,
            "live": False,
        }
        with packet_lock:
            packets.append(record)
        counter += 1
        time.sleep(random.uniform(0.2, 0.9))


def start_capture_thread():
    """Try live first, fall back to simulation."""
    global capture_thread
    live_ok = False
    try:
        from scapy.all import IP
        if os.geteuid() == 0:
            live_ok = True
    except Exception:
        pass

    target = try_live_capture if live_ok else simulate_capture
    capture_thread = threading.Thread(target=target, daemon=True)
    capture_thread.start()


# ─── Flask Routes ─────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/start", methods=["POST"])
def start_monitoring():
    global monitoring_active, packets, capture_thread, start_time
    if monitoring_active:
        return jsonify({"status": "already_running"})
    monitoring_active = True
    packets = []
    start_time = time.time()
    start_capture_thread()
    return jsonify({"status": "started"})


@app.route("/api/stop", methods=["POST"])
def stop_monitoring():
    global monitoring_active
    monitoring_active = False
    return jsonify({"status": "stopped"})


@app.route("/api/packets")
def get_packets():
    protocol = request.args.get("protocol", "").upper()
    src_ip   = request.args.get("src_ip", "").strip()
    dst_ip   = request.args.get("dst_ip", "").strip()
    service  = request.args.get("service", "").strip().upper()  # NEW: service filter

    with packet_lock:
        result = list(packets)

    # Protocol or service filter
    if protocol and protocol not in ("ALL", ""):
        if protocol in ("HTTP", "HTTPS", "HTTP-ALT", "HTTPS-ALT", "DNS", "SSH", "SMTP", "FTP"):
            # Filter by service name
            result = [p for p in result if p["service"].upper() == protocol]
        else:
            result = [p for p in result if p["protocol"] == protocol]

    if service:
        result = [p for p in result if p["service"].upper() == service]
    if src_ip:
        result = [p for p in result if src_ip in p["src_ip"]]
    if dst_ip:
        result = [p for p in result if dst_ip in p["dst_ip"]]

    return jsonify({"packets": result, "total": len(result)})


@app.route("/api/stats")
def get_stats():
    global start_time

    with packet_lock:
        all_packets = list(packets)

    total      = len(all_packets)
    proto_count = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
    total_size = 0
    max_size   = 0
    http_count  = 0
    https_count = 0

    for p in all_packets:
        proto_count[p["protocol"]] = proto_count.get(p["protocol"], 0) + 1
        sz = p["packet_size"]
        total_size += sz
        if sz > max_size:
            max_size = sz
        svc = p["service"].upper()
        if svc == "HTTP":
            http_count += 1
        elif svc in ("HTTPS", "HTTPS-ALT"):
            https_count += 1

    avg_size = round(total_size / total, 1) if total else 0

    # Packets per second
    elapsed = (time.time() - start_time) if start_time and monitoring_active else 0
    pps = round(total / elapsed, 2) if elapsed > 0 else 0

    service_count = {}
    for p in all_packets:
        svc = p["service"]
        service_count[svc] = service_count.get(svc, 0) + 1
    top_services = sorted(service_count.items(), key=lambda x: x[1], reverse=True)[:5]

    return jsonify({
        "total_packets":  total,
        "proto_count":    proto_count,
        "avg_size":       avg_size,
        "max_size":       max_size,
        "total_size":     total_size,
        "top_services":   top_services,
        "is_live":        monitoring_active,
        "http_count":     http_count,
        "https_count":    https_count,
        "pps":            pps,
    })


@app.route("/api/status")
def get_status():
    return jsonify({"monitoring": monitoring_active, "packet_count": len(packets)})


if __name__ == "__main__":
    app.run(debug=True, port=5000, threaded=True)
