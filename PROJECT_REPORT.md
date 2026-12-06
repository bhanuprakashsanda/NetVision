# NETVISION
## Real-Time Network Traffic Analyzer, Visualization, and Anomaly Detection

### Project Report

**Submitted by:** [Student Name]  
**Register/Roll Number:** [Register or Roll Number]  
**Course and Department:** [Course / Department]  
**Institution:** [College Name]  
**Project Guide:** [Guide Name]  
**Academic Year:** [Academic Year]  
**Submission Date:** [Date]

> Before submission, replace every bracketed field with accurate personal and college information. Add any institution-specific cover page, certificate, or formatting required by your department.

## Abstract

NetVision is a web-based educational application for observing network traffic. It can collect packet metadata from a selected network interface using Scapy, or generate sample traffic in Demo Mode when live packet capture is unavailable. The application displays packet records, traffic statistics, protocol counts, charts, local network information, and rule-based alerts through a Flask web interface.

The project demonstrates how packet capture, data processing, a REST API, and a browser dashboard can work together. Packet records are held in memory while the application is running. The alert rules are intended to demonstrate basic traffic analysis; they are not a replacement for a production intrusion-detection or prevention system.

**Keywords:** Network monitoring, packet capture, Scapy, Flask, traffic analysis, anomaly detection.

## 1. Introduction

Computers exchange information over networks in units called packets. Each packet may contain information such as source and destination addresses, protocol, ports, and packet size. Understanding these fields helps explain how network communication works and can help identify traffic patterns that deserve investigation.

NetVision provides a visual interface for exploring this information. It is designed for learning and demonstration: users can view packet details, compare protocol counts, inspect basic network information, and see warnings produced by simple analysis rules.

## 2. Problem Statement

Network traffic is difficult to understand when it is presented only as raw packet data or command-line output. Students need a simple way to observe packet metadata, see traffic summaries, and connect individual packets with broader network patterns. NetVision addresses this need with a browser-based dashboard and a Demo Mode that can be used without relying on live packet capture.

## 3. Aim and Objectives

The aim of the project is to build an educational network-traffic monitoring application with a browser-based interface.

The objectives are to:

- Capture packet metadata from a network interface when the operating system and permissions allow it.
- Provide generated sample traffic for demonstrations when live capture is unavailable.
- Display packet source, destination, protocol, size, timestamp, and available port information.
- Summarize traffic and visualize protocol and address distributions.
- Demonstrate rule-based alerts for selected traffic patterns.
- Present local machine and capture information through separate application pages.

## 4. Scope

NetVision focuses on observing packet metadata and presenting it in an understandable form. It does not block, modify, or control network traffic. The application currently stores packet records in memory rather than a database, and its alert results are indicators for review rather than confirmed security findings.

## 5. Technologies and Requirements

### Software

| Component | Use |
| --- | --- |
| Python | Backend application and analysis logic |
| Flask | Web server, page routes, and REST API |
| Scapy | Network interface discovery and packet capture |
| HTML and CSS | Page structure and presentation |
| JavaScript | API requests, page updates, and packet notifications |
| Chart.js | Dashboard charts |
| pytest | Automated tests |

The pinned Python packages are listed in `requirements.txt`: Flask 3.0.3, Scapy 2.5.0, psutil 6.0.0, and pytest 8.3.2. The browser loads Chart.js from a CDN, so an internet connection may be required for charts unless the library is hosted locally.

### Hardware and Operating Environment

A computer with Python and a web browser is sufficient for Demo Mode. Live capture requires a supported network interface and appropriate capture permissions. On Windows, Npcap may be required; other operating systems may also require packet-capture tools or elevated permissions.

## 6. System Design

The application has a browser-based front end and a Flask backend. The backend owns a packet-capture object shared by the API routes. Captured or generated records are summarized and returned to the browser as JSON.

```text
Network interface or Demo Mode
              |
              v
       Scapy / Demo generator
              |
              v
   Packet records in memory
              |
       +------+------+
       |             |
       v             v
 Statistics and   Anomaly rules
 protocol counts   and alerts
       |             |
       +------+------+
              v
        Flask REST API
              |
              v
 Browser pages, tables, and charts
```

## 7. Main Modules

| File or module | Responsibility |
| --- | --- |
| `app.py` | Creates the Flask app and serves the dashboard and information pages. |
| `capture/packet_capture.py` | Lists interfaces, starts and stops capture, generates Demo Mode packets, assigns packet IDs, and stores records in a bounded in-memory buffer. |
| `api/routes.py` | Provides API routes for capture control, packets, statistics, alerts, interfaces, status, and network information. |
| `analysis/statistics.py` | Calculates packet totals, byte totals, packet-size values, protocol counts, and the recent packets-per-second value. |
| `analysis/anomaly_detector.py` | Checks collected packets for configured rule-based patterns such as many destination ports or traffic changes. |
| `analysis/packet_analyzer.py` | Provides helper functions for normalizing packet-like dictionaries. |
| `utils/network_utils.py` | Reads basic local machine information such as hostname, local IP, and MAC address. |
| `templates/` | Contains the dashboard and the Live Packets, Analytics, Alerts, Network Info, and About pages. |
| `static/js/` and `static/css/` | Update page content from the API and define the user interface styling. |

## 8. Application Workflow

1. The user starts the Flask application and opens the dashboard in a browser.
2. The dashboard requests available interfaces and the current capture status.
3. The user selects Demo Mode or starts live capture on an interface.
4. In live mode, Scapy reads packets from the selected interface. In Demo Mode, the application creates sample packet records.
5. Each stored packet receives an ID and includes available metadata such as timestamp, source and destination addresses, protocol, size, ports, and selected protocol details.
6. The API returns packet data and calculated summaries. The packet list and dashboard refresh periodically.
7. The browser displays new packet notices, packet rows, metrics, charts, and any generated alerts. The graph pause control freezes chart updates without stopping capture.
8. The user can stop capture from the dashboard. Packet records remain in memory until cleared or the application process ends; the buffer retains at most 5,000 records.

## 9. Pages and API

### User Pages

- **Dashboard:** Capture controls, current status, summary metrics, charts, and recent packet notifications.
- **Live Packets:** A periodically refreshed list of recent packets, including ID, endpoints, protocol, and size.
- **Analytics:** Packet and byte totals, packet-size statistics, alert count, and protocol breakdown.
- **Alerts:** Rule-based warnings, or an explanation when no alert has been detected.
- **Network Info:** Detected host and local network values. Values not supplied by the application are identified as unavailable.
- **About:** Project workflow, protocol descriptions, and scope information.

### REST API Routes

| Route | Purpose |
| --- | --- |
| `GET /api/interfaces` | Returns available capture interfaces. |
| `GET /api/status` | Returns capture and Demo Mode status. |
| `POST /api/capture/start` | Starts live or demo capture. |
| `POST /api/capture/stop` | Stops capture. |
| `GET /api/packets` | Returns the latest packet records. |
| `GET /api/statistics` | Returns traffic and protocol summaries. |
| `GET /api/alerts` | Returns alerts found in the collected packets. |
| `DELETE /api/alerts` | Clears the packet buffer used by the alert analysis. |
| `GET /api/network-info` | Returns detected local machine and capture information. |

## 10. Anomaly Detection

The anomaly detector applies simple rules to the current packet buffer. Examples include a source contacting many distinct destination ports and a recent group of packets carrying more bytes than a comparison group. It can also flag a high packet count associated with one source. These are demonstration heuristics; they may produce false positives and should not be treated as proof of malicious activity.

## 11. Installation and Execution

From the project directory on Windows, create the virtual environment, install dependencies, and start the application:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Open `http://127.0.0.1:5000/` in a browser. Select **Demo Mode** to display generated sample traffic. To capture real packets, select an interface and use **Start Capture**; install and configure Npcap and permissions if required by the system.

Run the automated tests with:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

## 12. Testing and Results

The project includes tests for packet analysis, anomaly detection, and statistics. The test suite passed **11 tests** in the development environment during preparation of this report. A browser smoke test using Demo Mode also confirmed that packet records, analytics, the address charts, and packet notifications update with generated sample data.

When there is no captured traffic, the application displays zero-valued analytics, waiting or no-alert messages, and instructions to start Demo Mode or live capture. This is an expected empty state, not evidence that the application has failed.

## 13. Limitations and Future Work

Current limitations include:

- Packet data is held in memory and is not retained after the application process exits.
- The API returns a limited recent packet list, while the in-memory capture buffer is bounded.
- Live capture depends on operating-system support, interface selection, capture drivers, and permissions.
- Some network values, such as the default gateway, are not currently discovered by the application.
- Alert rules are basic heuristics and require further calibration and time-window testing.
- Chart.js is loaded from a CDN in the current dashboard.

Possible future improvements include persistent storage and export, packet filtering and search, more accurate time-window analysis, configurable alert thresholds, improved network-interface details, and additional integration tests.

## 14. Conclusion

NetVision combines packet capture, traffic summaries, simple anomaly rules, and browser-based visualization in one educational application. Its Demo Mode makes the workflow accessible even when live packet capture is unavailable. The project provides a practical foundation for learning how network packets are represented and how basic traffic analysis can be presented to users.

## References

1. Flask Documentation, https://flask.palletsprojects.com/
2. Scapy Documentation, https://scapy.readthedocs.io/
3. Chart.js Documentation, https://www.chartjs.org/docs/latest/
4. NetVision source code and automated tests.