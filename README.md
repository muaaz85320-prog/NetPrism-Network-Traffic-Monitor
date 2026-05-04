# 🔭 NetPrism — Network Traffic Monitor

> A real-time network packet capture and analysis dashboard built with Flask and Chart.js.

---

## 📸 Overview

NetPrism is a lightweight, browser-based network monitoring tool that captures and visualizes live network traffic in real time. It supports both **live packet capture** (via Scapy, requires root) and a **simulated mode** that works out of the box — no special privileges needed.

The dashboard provides protocol breakdowns, per-packet details, top services, packets-per-second trends, and flexible filtering — all updating live in your browser.

---

## ✨ Features

- 📡 **Live packet capture** using Scapy (TCP, UDP, ICMP)
- 🎲 **Simulation mode** — realistic traffic generation when live capture isn't available
- 📊 **Real-time charts** — doughnut (protocol breakdown) + line (packets/sec over time)
- 🔍 **Multi-field filtering** — by protocol, service, source IP, and destination IP
- 🗂️ **Packet table** — displays the last 200 packets with full metadata
- 🌐 **Port-to-service mapping** — 25+ common ports (HTTP, HTTPS, DNS, SSH, SMTP, RDP, etc.)
- 📈 **Stats panel** — total packets, avg/max size, HTTP vs HTTPS counts, top services
- 🔐 **Login screen** — simple front-end auth gate
- 🏷️ **Live / Sim badge** — clearly indicates the current capture mode

---

## 🛠️ Tech Stack

| Layer     | Technology                  |
|-----------|-----------------------------|
| Backend   | Python, Flask, Flask-CORS   |
| Capture   | Scapy (optional)            |
| Frontend  | HTML, CSS, Vanilla JS       |
| Charts    | Chart.js 4.x                |
| Fonts     | Space Grotesk, JetBrains Mono, Syne |

---

## 🚀 Getting Started

### Prerequisites

- Python 3.8+
- pip

### Installation

```bash
# Install dependencies
pip install flask flask-cors

# Optional: for live capture
pip install scapy
```

### Run

```bash
# Simulation mode (no root required)
python app.py

```

Then open your browser at `http://localhost:5000`.

**Default login credentials:**
```
Username: admin
Password: 1234
```
