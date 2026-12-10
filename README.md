# Cybersecurity Lab Portfolio

Projects from my cybersecurity studies covering offline network analysis, intrusion detection, and secure Python development.

| Project | What it demonstrates |
| --- | --- |
| [ICS Discovery](ics_discovery/) | Analyze industrial network captures with Python and TShark. Inventory endpoints, summarize traffic, identify observed Modbus/TCP client and server roles, and export HTML, JSON, and CSV reports. Includes automated tests and a synthetic capture for reproduction. |
| [Intrusion detection rules](intrusion-detection-rules/) | Write Suricata alerts for TCP traffic to the Telnet port and a lab marker in HTTP requests. |
| [Secure subprocess example](secure_by_design/) | Run a fixed system command from Python using an argument list and handle errors. |

To try the main project, install Python 3.9+ and TShark, then run the demo from this directory.

```sh
cd ics_discovery
python3 ics_discovery.py examples/modbus-demo.pcap -o reports/demo
python3 -m unittest discover -s tests -v
```

Open `ics_discovery/reports/demo/report.html` from the portfolio root to explore the results in a browser.
