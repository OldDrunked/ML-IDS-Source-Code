# ML-IDS-Source-Code
Development of an ML-Based Intrusion Detection System (IDS) for DoS-Mitigation
# ML-Based Intrusion Detection System (IDS) for DoS Mitigation

An automated Network Security tool developed as a graduation project at Bauman Moscow State Technical University (BMSTU). The system monitors real-time network traffic flows, analyzes key telemetry metrics, and automatically mitigates DoS/DDoS anomalies.

## 🛠️ Tech Stack & Environment
* **Language:** Python
* **Network & Packet Analysis:** Custom L3/L4 packet processing, TCP (SYN/ACK), UDP, ICMP protocols
* **Environment:** Isolated infrastructure testbed (Windows & Linux VMs) deployed via Oracle VirtualBox
* **Dataset Used:** CICIDS2017 (highly structured network traffic evaluation dataset)

## ⚡ Core Features
* **Traffic Flow Monitoring:** Real-time analysis of critical network parameters including *Flow Duration* and *Flow Bytes/s*.
* **Automated Mitigation:** Built-in programmatic logic to instantly detect anomalous traffic spikes and automatically block malicious IP addresses.
* **Efficient Packet Buffering:** Custom mechanisms for packet handling and continuous system logging for subsequent forensic analysis.

## 📂 Repository Structure
* `/src` — Core Python scripts containing traffic processing and detection logic.
* `README.md` — Project documentation.

---
*Developed for research and practical application in Secure Infrastructure Design and Incident Response.*
