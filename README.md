# NetVision – Real-Time Network Traffic Analyzer, Visualization & Anomaly Detection System

NetVision is a college-level network monitoring application that captures real network packets when permissions allow and falls back to demo data when packet capture is unavailable. It analyzes traffic, displays live packet statistics, visualizations, and anomaly alerts, and helps students explain core computer networking concepts.

## Features

- Real-time packet capture using Scapy when supported by the OS
- Demo mode for classroom presentations and unsupported environments
- Interface detection and selection
- Live packet table with details panel
- Protocol summary and network statistics
- Charts for traffic trends and protocol breakdowns
- Rule-based anomaly detection for spikes, scans, and high packet rates
- Alerts system with severity levels
- Local network information and educational protocol explanations
- Responsive dashboard suitable for a college demonstration

## Technologies

- Python
- Flask
- Scapy
- HTML
- CSS
- JavaScript
- Chart.js
- SQLite (optional, not required for the base application)

## Architecture

The backend runs a Flask application with a packet capture engine, analyzer, and anomaly detection logic. Captured packets are normalized and sent to the front-end dashboard through REST endpoints for live rendering.

## Installation

Create a virtual environment:

```bash
python -m venv venv
```

Activate it:

Windows:

```bash
venv\Scripts\activate
```

Linux/macOS:

```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Running

Start the application:

```bash
python app.py
```

Then open the browser at:

```text
http://127.0.0.1:5000/
```

## Packet capture permissions

Packet capture on Windows often requires Npcap or WinPcap and, in some cases, administrator privileges. On Linux and macOS, you may need to run the app with elevated permissions or install the required packet capture tools.

If Scapy cannot access the interface, NetVision will show the status and continue in demo mode instead of pretending to capture real traffic.

## Demo Mode

Use the Demo Mode button in the dashboard to generate realistic-looking traffic for classroom presentations when real capture is unavailable.

## Troubleshooting

- If Scapy fails to list interfaces, install Npcap on Windows.
- If packets are not visible, check whether you are running in demo mode.
- If the app cannot bind to the port, stop other Python services or change the port in app.py.
- If a packet has missing fields, the analyzer handles it gracefully without crashing.

## Project summary

This project demonstrates network packet analysis, protocol understanding, traffic visualization, and security-oriented monitoring in a straightforward student-friendly application.
