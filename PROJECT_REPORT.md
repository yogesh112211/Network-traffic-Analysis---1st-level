# Network Traffic Analyzer

## Overview

This is a small Python project for looking at basic network traffic information. It reads packet details from a CSV file and calculates a few statistics. There is also an optional live capture mode using Scapy.

## Main features

- Count packets by protocol (TCP, UDP, ICMP and other).
- Calculate packet count, total size and average size.
- Find common source and destination IP addresses.
- Find the most common destination port.
- Save a text report and a protocol chart.
- Capture basic IPv4 packet metadata when Scapy is installed.

## Tools used

- Python
- CSV module from Python
- Matplotlib for the chart
- Scapy for optional packet capture

## How it works

The program displays a simple menu. It can load the sample CSV, read a different CSV file, or start a live capture. The analysis function counts protocols and IP addresses and calculates the total and average packet size.

The sample CSV contains fictional records for testing. When this sample is analyzed, it has 24 records: 12 TCP, 7 UDP and 5 ICMP packets, with a total size of 14,374 bytes.

## Running it

Install the packages:

```bash
pip install -r requirements.txt
```

Start the program:

```bash
python main.py
```

Choose option 1 to try the included data first. The program creates a `reports` folder and saves its output there.

## Limitations and possible improvements

The live capture mode currently handles IPv4 packets only. The project shows basic traffic statistics and does not detect every type of network attack. It could be extended with IPv6 support, filtering, and traffic-over-time graphs.

## Small note

This project is intended as a practical learning and portfolio exercise. It records packet metadata only and should be used only on networks where monitoring is permitted.
