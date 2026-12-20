# Mini Project Report

## Network Traffic Analyzer

**Student Name:** ____________________  
**Roll Number:** ____________________  
**Course:** BCA  
**Subject:** ____________________

## 1. Introduction

Network traffic is the data that moves between computers and other devices. This project is a basic program made in Python to read packet information and show a few details about the traffic.

## 2. Objectives

- To understand basic network packets and protocols.
- To read traffic information from a CSV file.
- To count packets based on protocol.
- To find commonly used source and destination IP addresses.
- To create a simple report and graph.

## 3. Software Used

- Python
- CSV module
- Matplotlib for the graph
- Scapy for optional live packet capture
- Visual Studio Code or another Python editor

## 4. Working

When the program starts, it shows a menu. The first option reads the sample CSV file. The second option allows another CSV file to be used. The third option can capture basic packet information from a live network if Scapy and the required permissions are available.

After reading the data, the program counts the protocols and IP addresses. It also calculates the total number of packets, total size and average packet size. The result is printed on the screen and saved as a text file. A bar graph is also saved when Matplotlib is installed.

## 5. Sample Data

The file `data/sample_traffic.csv` contains example records. These records are fictional and are only used to demonstrate the program.

## 6. Result

When the sample file is analyzed, the program finds 24 packet records: 12 TCP, 7 UDP and 5 ICMP. The total packet size in the sample is 14,374 bytes. The program saves the report in the `reports` folder.

## 7. Conclusion

This mini project shows how Python can be used for a basic analysis of network traffic information. It gives practice with CSV files, functions, loops, dictionaries and simple graphs. It is a beginner project and not a full network monitoring tool.

## 8. Future Improvements

- Add IPv6 packet support.
- Add a filter for selected IP addresses.
- Show traffic over time.
- Add more protocol details.

## 9. Viva Questions

**1. What is network traffic?**  
It is the data sent and received by devices on a network.

**2. What is a packet?**  
A packet is a small unit of data sent over a network.

**3. What is TCP?**  
TCP is a transport protocol that provides reliable and ordered data delivery.

**4. What is UDP?**  
UDP is a transport protocol that sends data without the same delivery and ordering guarantees as TCP.

**5. What is an IP address?**  
An IP address is used to identify a device or network interface for communication.

**6. Why is CSV used?**  
CSV stores data in rows and columns and is easy to read using Python.

**7. What is Scapy used for in this project?**  
Scapy is used for optional live packet capture.

**8. Does this project detect all cyberattacks?**  
No. It only displays basic traffic statistics.
