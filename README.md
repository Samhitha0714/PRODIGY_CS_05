# PRODIGY_CS_05 – Network Packet Analyzer

**Internship Reference:** Prodigy Infotech – Cyber Security Internship  
**Task Number:** Task 05 (`PRODIGY_CS_05`)

---

## 1. Project Objective
Develop a passive, authorized network packet analyzer using Python and Scapy that captures, parses, filters, summarizes, and exports network traffic safely.

## 2. Task Description
The analyzer listens passively on a user-selected authorized network interface (with strict packet-count and duration caps), identifies `TCP`, `UDP`, `ICMP`, `DNS`, `HTTP`, and `HTTPS/TLS` traffic, extracts IP/port/size/timestamp metadata, redacts sensitive payload patterns, provides live protocol statistics, and exports filtered summaries to CSV.

## 3. Features
- Authorized network interface dropdown populated from local system interfaces
- **Start Capture** and safe **Stop Capture** controls with bounded max packets (`1–500`) and duration (`1–120s`)
- Offline **Load Synthetic Demo Trace** mode for safe non-privileged demonstrations
- Live packet table displaying timestamp, source IP, destination IP, protocol, source port, destination port, and packet size
- Interactive filters by **Protocol**, **Source IP**, and **Destination IP**
- Clickable packet row details panel with automatic sensitive-payload redaction
- Live statistics dashboard (captured count, filtered count, total bytes, protocol distribution)
- **Export CSV** and **Clear Results** actions
- Helpful Windows Npcap and Administrator privilege error guidance

## 4. Technologies Used
- Python 3.11+ (tested on Python 3.12.4)
- Scapy
- Flask
- HTML5, CSS3, JavaScript
- Pytest

## 5. Project Structure
```text
PRODIGY_CS_05/
├── main.py
├── network_analyzer.py
├── requirements.txt
├── .gitignore
├── README.md
├── templates/
│   └── index.html
├── static/
│   └── styles.css
├── tests/
│   └── test_network_analyzer.py
├── outputs/
└── screenshots/
    └── packet_analyzer_ui.png
```

## 6. Installation Instructions (Windows PowerShell)
```powershell
git clone https://github.com/<your-username>/PRODIGY_CS_05.git
cd PRODIGY_CS_05
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

## 7. Dependency Installation (Windows PowerShell)
```powershell
pip install -r requirements.txt
```
*(For live packet capture on Windows, also install **Npcap** and run PowerShell as Administrator.)*

## 8. Execution Commands (Windows PowerShell)
```powershell
python main.py
```
Then open `http://127.0.0.1:5005` in your browser.

## 9. Usage Instructions
1. Select an authorized network interface and set **Max Packets** and **Max Duration**.
2. Click **Start Capture** (or **Load Synthetic Demo Trace** for an offline sample without admin privileges).
3. Filter traffic by **Protocol**, **Source IP**, or **Destination IP**, and click any row to inspect redacted packet details.
4. Click **Stop Capture** to halt early, **Export CSV** to save summaries, or **Clear Results** to reset.

## 10. Testing Instructions (Windows PowerShell)
```powershell
python -m pytest -v
```
Automated tests use synthetic Scapy packets (requiring no Administrator privileges) to validate protocol identification, IP/port/timestamp extraction, payload redaction, TLS non-decryption, filtering, statistics, and CSV export.

## 11. Screenshots
![PRODIGY_CS_05 Network Packet Analyzer](screenshots/packet_analyzer_ui.png)

## 12. Limitations
- Live raw packet capture on Windows requires **Npcap** and **Administrator privileges**.
- Does not decrypt `HTTPS/TLS` traffic and truncates payload previews to 160 characters for safety and readability.

## 13. Ethical Considerations
- Only capture traffic on networks and interfaces you own or have explicit written authorization to monitor.
- Contains zero packet injection, ARP spoofing, or man-in-the-middle capabilities; sensitive headers/tokens are automatically redacted.
