# Network Traffic Analyzer

## 1. Introduction

For this project, I made a small Python program to understand the kind of information that can be found in network traffic. The program reads packet details from a CSV file and gives a summary of the traffic.

I wanted to keep the project simple so that it is easy to run and understand. There is also an option to capture live IPv4 packets using Scapy.

## 2. Objective

The main objective is to:
- Read packet information from a CSV file.
- Count how many packets use each protocol.
- Check the source and destination IP addresses that appear most often.
- Calculate the total and average packet size.
- Save the analysis results for later viewing.

## 3. Tools and libraries

The project uses the following:

| Tool / Library | Use |
| --- | --- |
| Python | Main programming language |
| CSV module | Reading packet data from a CSV file |
| Matplotlib | Creating a protocol chart |
| Scapy | Optional live packet capture |

The CSV module is included with Python. Matplotlib and Scapy are installed separately through the requirements file.

## 4. How the program works

When the program starts, it shows a menu. The user can select the sample CSV file, provide another CSV file, or choose the live capture option.

For CSV analysis, the program reads the packet records and groups the information by protocol and IP address. It also calculates the packet count, total packet size, and average packet size. The results are saved in a text report, and a chart is created for the protocol counts.

The live capture option uses Scapy to read basic IPv4 packet details. It is optional, so the CSV analysis can still be used without running a live capture.

## 5. Sample data and observation

The repository includes sample records so the program can be tested without capturing traffic from a real network.

The sample file contains 24 records:
- TCP: 12 packets
- UDP: 7 packets
- ICMP: 5 packets
- Total packet size: 14,374 bytes

TCP is the most common protocol in this sample. These values describe only the included test data; they should not be treated as a measurement of a real network.

## 6. How to run the project

Make sure Python 3 is installed. Open a terminal in the project folder and install the required packages:

```bash
pip install -r requirements.txt
```

Then start the program:

```bash
python main.py
```

Choose the sample CSV option first to try the analysis. The program creates a `reports` folder for the generated output.

## 7. Limitations

This is a basic learning project, so it has some limitations:
- Live capture currently works with IPv4 packets only.
- The program gives traffic statistics; it does not identify or prevent every network attack.
- The sample CSV data is fictional and is only meant for testing.
- Live capture may require administrator or root permissions, depending on the operating system.

## 8. Conclusion and future improvements

This project helped me practise reading structured data with Python and understanding basic packet information such as protocols, IP addresses, and packet sizes.

Some improvements that could be added later are IPv6 support, options to filter packets, and graphs showing traffic over time.

The project should only be used to monitor networks where permission has been given.
