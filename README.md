# Network Traffic Analyzer

This is a small Python mini project for learning the basics of network traffic analysis. It reads packet information from a CSV file and shows some simple statistics.

## Features

- Counts TCP, UDP, ICMP and other packets.
- Shows total packets, total bytes and average packet size.
- Displays common source and destination IP addresses.
- Shows the most common destination port.
- Saves a text report and a basic bar chart.
- Has an optional live packet capture feature using Scapy.

The sample traffic is made up for practice. It is not a real network capture. The program reads packet details such as IP addresses, protocol, ports and size. It does not read message contents or passwords.

## Requirements

- Python 3.9 or newer
- Matplotlib (for the graph)
- Scapy (only needed for live capture)

Install the packages from this folder:

```bash
pip install -r requirements.txt
```

## Run the project

```bash
python main.py
```

On Windows, `py main.py` can also be used. Select an option from the menu:

1. Analyze the sample CSV file.
2. Analyze another CSV file with the same column names.
3. Capture live IPv4 packet information.
4. Exit.

The report and graph are saved in the `reports` folder. This folder is created when the program runs.

## Live capture

Live capture is optional. It needs Scapy and may need administrator or root permission. On Windows, Npcap may also be required. Only capture traffic on your own device or a network where you have permission. The interface name can be different on each computer.

## CSV columns

The CSV file should have these columns:

```text
timestamp,source_ip,destination_ip,protocol,source_port,destination_port,packet_size
```

## What I learned from this project

This project uses Python functions, loops, lists, dictionaries, CSV file handling, exception handling and the `Counter` class. Matplotlib is used for a simple graph.

## Limitations

- The live capture part currently handles IPv4 packets only.
- It shows basic statistics and does not identify every network attack.
- The results depend on the CSV data or the network interface being used.
