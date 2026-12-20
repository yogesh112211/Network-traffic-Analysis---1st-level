"""Simple Network Traffic Analyzer - a beginner-friendly BCA project.

The program reads packet-summary data from a CSV file. It can also capture
basic packet metadata from a live network when Scapy and the required
permissions are available. It does not inspect packet contents.
"""

import csv
import os
from collections import Counter
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAMPLE_FILE = os.path.join(BASE_DIR, "data", "sample_traffic.csv")
REPORT_DIR = os.path.join(BASE_DIR, "reports")
CSV_COLUMNS = [
    "timestamp",
    "source_ip",
    "destination_ip",
    "protocol",
    "source_port",
    "destination_port",
    "packet_size",
]
REQUIRED_COLUMNS = set(CSV_COLUMNS)


def ensure_folders():
    """Create folders used by the project if they do not exist."""
    os.makedirs(os.path.join(BASE_DIR, "data"), exist_ok=True)
    os.makedirs(REPORT_DIR, exist_ok=True)


def read_traffic_file(file_path):
    """Read packet summary rows from a CSV file."""
    rows = []

    try:
        with open(file_path, "r", newline="", encoding="utf-8") as csv_file:
            reader = csv.DictReader(csv_file)

            if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(reader.fieldnames):
                print("The CSV file does not have the required columns.")
                print("Required columns:", ", ".join(sorted(REQUIRED_COLUMNS)))
                return []

            for line_number, row in enumerate(reader, start=2):
                try:
                    packet_size = int(row["packet_size"])
                    if packet_size < 0:
                        raise ValueError("packet size cannot be negative")

                    rows.append(
                        {
                            "timestamp": row["timestamp"].strip(),
                            "source_ip": row["source_ip"].strip() or "Unknown",
                            "destination_ip": row["destination_ip"].strip() or "Unknown",
                            "protocol": row["protocol"].strip().upper() or "OTHER",
                            "source_port": row["source_port"].strip() or "-",
                            "destination_port": row["destination_port"].strip() or "-",
                            "packet_size": packet_size,
                        }
                    )
                except (ValueError, TypeError):
                    print(f"Skipping invalid row at line {line_number}.")

    except FileNotFoundError:
        print("File not found:", file_path)
    except OSError as error:
        print("Could not read the file:", error)

    return rows


def make_chart(protocol_counts):
    """Save a simple protocol chart. Matplotlib is optional."""
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        print("Chart not created. Install matplotlib with: pip install matplotlib")
        return None

    if not protocol_counts:
        return None

    chart_path = os.path.join(REPORT_DIR, "protocol_distribution.png")
    labels = list(protocol_counts.keys())
    values = list(protocol_counts.values())

    plt.figure(figsize=(7, 4))
    plt.bar(labels, values)
    plt.title("Network Traffic by Protocol")
    plt.xlabel("Protocol")
    plt.ylabel("Number of Packets")
    plt.tight_layout()
    plt.savefig(chart_path)
    plt.close()
    return chart_path


def analyze_traffic(rows, source_name="CSV file"):
    """Display traffic statistics and save a text report."""
    if not rows:
        print("No valid traffic records were found.")
        return

    protocol_counts = Counter(row["protocol"] for row in rows)
    source_counts = Counter(row["source_ip"] for row in rows)
    destination_counts = Counter(row["destination_ip"] for row in rows)
    destination_port_counts = Counter(
        row["destination_port"]
        for row in rows
        if row["destination_port"] != "-"
    )

    total_packets = len(rows)
    total_bytes = sum(row["packet_size"] for row in rows)
    average_size = total_bytes / total_packets

    top_source = source_counts.most_common(1)[0]
    top_destination = destination_counts.most_common(1)[0]
    largest_packet = max(rows, key=lambda row: row["packet_size"])
    top_port = destination_port_counts.most_common(1)[0] if destination_port_counts else None

    lines = [
        "NETWORK TRAFFIC ANALYSIS REPORT",
        "=" * 36,
        f"Analysis date: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}",
        f"Input source: {source_name}",
        "",
        "GENERAL INFORMATION",
        f"Total packets: {total_packets}",
        f"Total data size: {total_bytes} bytes",
        f"Average packet size: {average_size:.2f} bytes",
        "",
        "PROTOCOL SUMMARY",
    ]

    for protocol, count in protocol_counts.most_common():
        percentage = (count / total_packets) * 100
        lines.append(f"{protocol}: {count} packets ({percentage:.1f}%)")

    lines.extend(
        [
            "",
            "TOP IP ADDRESSES",
            f"Most common source IP: {top_source[0]} ({top_source[1]} packets)",
            f"Most common destination IP: {top_destination[0]} ({top_destination[1]} packets)",
            f"Largest packet: {largest_packet['packet_size']} bytes",
        ]
    )

    if top_port:
        lines.append(f"Most common destination port: {top_port[0]} ({top_port[1]} packets)")

    lines.extend(
        [
            "",
            "NOTE",
            "This report contains packet metadata only. It does not show message contents.",
        ]
    )

    report_text = "\n".join(lines)
    print("\n" + report_text)

    report_path = os.path.join(REPORT_DIR, "traffic_report.txt")
    try:
        with open(report_path, "w", encoding="utf-8") as report_file:
            report_file.write(report_text)
        print("\nText report saved to:", report_path)
    except OSError as error:
        print("Could not save the report:", error)

    chart_path = make_chart(protocol_counts)
    if chart_path:
        print("Protocol chart saved to:", chart_path)


def capture_live_traffic():
    """Capture basic packet metadata using Scapy."""
    try:
        from scapy.all import IP, TCP, UDP, ICMP, sniff
    except ImportError:
        print("Scapy is not installed. Run: pip install scapy")
        return

    print("\nLive capture records packet metadata only.")
    print("Use this only on a network you own or have permission to monitor.")

    interface = input("Network interface (press Enter for default): ").strip() or None
    try:
        duration = int(input("Capture duration in seconds (5 to 60): ").strip())
        if not 5 <= duration <= 60:
            print("Please enter a duration from 5 to 60 seconds.")
            return
    except ValueError:
        print("Please enter a whole number for the duration.")
        return

    captured_rows = []

    def save_packet(packet):
        if IP not in packet:
            return

        ip_layer = packet[IP]
        protocol = "OTHER"
        source_port = "-"
        destination_port = "-"

        if TCP in packet:
            protocol = "TCP"
            source_port = str(packet[TCP].sport)
            destination_port = str(packet[TCP].dport)
        elif UDP in packet:
            protocol = "UDP"
            source_port = str(packet[UDP].sport)
            destination_port = str(packet[UDP].dport)
        elif ICMP in packet:
            protocol = "ICMP"

        captured_rows.append(
            {
                "timestamp": datetime.fromtimestamp(float(packet.time)).strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": ip_layer.src,
                "destination_ip": ip_layer.dst,
                "protocol": protocol,
                "source_port": source_port,
                "destination_port": destination_port,
                "packet_size": len(packet),
            }
        )

    print("Capture started. Use your computer normally during the capture...\n")
    try:
        sniff(iface=interface, timeout=duration, prn=save_packet, store=False)
    except PermissionError:
        print("Permission denied. Run the terminal as Administrator or use sudo.")
        return
    except Exception as error:
        print("Capture could not start:", error)
        print("On Windows, check that Npcap is installed and the interface name is correct.")
        return

    if not captured_rows:
        print("No IPv4 packets were captured. Try another interface or a longer duration.")
        return

    capture_path = os.path.join(BASE_DIR, "data", "live_capture.csv")
    try:
        with open(capture_path, "w", newline="", encoding="utf-8") as csv_file:
            writer = csv.DictWriter(csv_file, fieldnames=CSV_COLUMNS)
            writer.writeheader()
            writer.writerows(captured_rows)
    except OSError as error:
        print("Could not save captured traffic:", error)
        return

    print(f"Captured {len(captured_rows)} IPv4 packets.")
    print("Capture saved to:", capture_path)
    analyze_traffic(captured_rows, "Live network capture")


def show_menu():
    print("\n--------------------------------------")
    print("       NETWORK TRAFFIC ANALYZER")
    print("--------------------------------------")
    print("1. Analyze sample traffic")
    print("2. Analyze my own CSV file")
    print("3. Capture live network traffic")
    print("4. Exit")


def main():
    ensure_folders()

    while True:
        show_menu()
        choice = input("Enter your choice: ").strip()

        if choice == "1":
            rows = read_traffic_file(SAMPLE_FILE)
            analyze_traffic(rows, "Sample traffic data")
        elif choice == "2":
            file_path = input("Enter the full path of your CSV file: ").strip().strip('"')
            rows = read_traffic_file(file_path)
            analyze_traffic(rows, file_path)
        elif choice == "3":
            capture_live_traffic()
        elif choice == "4":
            print("Thank you for using Network Traffic Analyzer.")
            break
        else:
            print("Invalid choice. Please select 1, 2, 3 or 4.")


if __name__ == "__main__":
    main()
