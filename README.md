# Network Traffic Analyzer

A small Python project to explore basic network traffic information from a CSV file, with an optional live capture mode.

## What it does

- Counts TCP, UDP, ICMP and other packets.
- Calculates total bytes and average packet size.
- Lists frequently seen source and destination IP addresses.
- Shows common destination ports.
- Saves a text summary and a simple protocol chart.
- Can optionally capture basic IPv4 packet details with Scapy.

The included CSV contains made-up sample records for testing. It is not a real capture. This tool records packet metadata (such as IP addresses, protocol, ports and size); it does not inspect message contents or passwords.

## Run locally

You need Python 3.9 or newer.

```bash
pip install -r requirements.txt
python main.py
```

On Windows, `py main.py` also works. Choose an option from the menu:

1. Analyze the sample CSV.
2. Analyze another CSV with the same column names.
3. Capture live IPv4 packet metadata.
4. Exit.

Reports and charts are created in the `reports` folder when the program runs.

## Optional live capture

Live capture requires Scapy and may need Administrator/root permissions. Windows may also need Npcap. Interface names differ between computers. Only capture on devices and networks that you own or have permission to monitor.

## CSV format

```text
timestamp,source_ip,destination_ip,protocol,source_port,destination_port,packet_size
```

## Project structure

```text
network-traffic-analysis/
├── data/
│   └── sample_traffic.csv
├── reports/                 # generated when the program runs
├── main.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Limitations

- Live capture currently handles IPv4 packets only.
- This is a basic traffic summary tool, not an intrusion detection system.
- Results depend on the supplied CSV or the selected network interface.
