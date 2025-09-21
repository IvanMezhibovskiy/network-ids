#!/usr/bin/env python3

from scapy.all import *
import datetime
import time
from collections import defaultdict, deque
import smtplib
from email.mime.text import MIMEText
import socket
import sys
import argparse
import signal
import ipaddress

# =========================
# Configuration (Hardcoded)
# =========================
LOG_FILE = "ids.log"               # Log file name
THRESHOLD_SYN = 50                 # Max SYN packets before alert
THRESHOLD_CONN_RATE = 20           # Not used currently, but kept for compatibility
WINDOW = 60                        # Connection rate window in seconds
TRUSTED_IPS = ["127.0.0.1", "::1"] # Trusted IP addresses

EMAIL_ENABLED = False              # Set to True if email alerts are needed
SMTP = {
    "server": "smtp.example.com",
    "port": 587,
    "sender": "alert@example.com",
    "recipient": "admin@example.com",
    "app_password": "your_app_password"
}

# =========================
# Helper Functions
# =========================
def is_trusted(ip):
    try:
        ip_clean = ip.split('%')[0]
        ip_obj = ipaddress.ip_address(ip_clean)
        for trusted in TRUSTED_IPS:
            trusted = trusted.lower()
            if trusted in ['localhost', '127.0.0.1'] or (trusted == '::1' and ip_obj.is_loopback):
                return True
            if ip == '::1' and ip_obj.is_loopback:
                return True
            if str(ip_obj) == trusted:
                return True
        return False
    except Exception:
        return False

syn_count = defaultdict(int)
conn_log = defaultdict(lambda: deque())
alerted_ips = set()

def log_alert(message):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] ALERT:  {message}"
    try:
        with open(LOG_FILE, "a") as f:
            f.write(log_entry + "\n")
        print(f"ALERT logged: {message}")
    except Exception as e:
        print(f"Failed to write to log: {e}")

def send_email_alert(subject, body):
    if not EMAIL_ENABLED or not SMTP:
       return
    try:
       msg = MIMEText(body)
       msg['Subject'] = subject
       msg['From'] = SMTP.get('sender', '')
       msg['To'] = SMTP.get('recipient', '')

       server = smtplib.SMTP(SMTP.get('server', ''), SMTP.get('port', 587))
       server.starttls()
       server.login(SMTP.get('sender', ''), SMTP.get('app_password', ''))
       server.send_message(msg)
       server.quit()
       print("Email alert sent successfully")
    except Exception as e:
        print(f"Failed to send email: {e}")

# =========================
# Detection Functions
# =========================
def detect_syn_packet_flood(packet):
    if packet.haslayer(TCP) and packet[TCP].flags == 2:  # SYN flag
        src_ip = packet[IP].src if packet.haslayer(IP) else "Unknown"

        if is_trusted(src_ip):
            return

        syn_count[src_ip] += 1

        if syn_count[src_ip] > THRESHOLD_SYN and src_ip not in alerted_ips:
            alert_msg = f"SYN Flood detected from {src_ip} ({syn_count[src_ip]} SYN packets)"
            log_alert(alert_msg)
            send_email_alert("IDS Alert - SYN flood", alert_msg)
            alerted_ips.add(src_ip)

port_scan_tracker = defaultdict(lambda: {
    'ports': set(),
    'last_seen': time.time()
})

def detect_port_scanner(packet):
    if packet.haslayer(TCP) and packet[TCP].flags == 2:
        src_ip = packet[IP].src if packet.haslayer(IP) else "Unknown"
        dst_port = packet[TCP].dport

        if is_trusted(src_ip):
            return

        tracker = port_scan_tracker[src_ip]
        tracker['ports'].add(dst_port)
        tracker['last_seen'] = time.time()

        if len(tracker['ports']) > 10:
            alert_msg = f"Port scan detected from {src_ip} ({len(tracker['ports'])} ports scanned)"
            log_alert(alert_msg)
            send_email_alert("IDS Alert - Port scan", alert_msg)
            tracker['ports'].clear()

packet_count = 0
def packet_handler(packet):
    global packet_count
    packet_count += 1

    if packet_count % 10 == 0:
        print(f"Packets processed: {packet_count}")

    if packet.haslayer(TCP) and packet[TCP].flags == 2:
        src_ip = packet[IP].src
        dst_port = packet[TCP].dport
        print(f"SYN packet: {src_ip} -> Port {dst_port}")

    detect_syn_packet_flood(packet)
    detect_port_scanner(packet)

# =========================
# Main Entry
# =========================
if __name__ == "__main__":
    def signal_handler(sig, frame):
        print("\n[!] Stopping IDS...")
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    parser = argparse.ArgumentParser(description="Network Intrusion Detection System")
    parser.add_argument("-i", "--interface", required=True, help="Network interface (e.g., wlan0, eth0)")
    args = parser.parse_args()

    try:
        print(f"Starting IDS on interface {args.interface}...")
        sniff(iface=args.interface, prn=packet_handler, store=0)
    except PermissionError:
        print("Error: Need root privileges! Run with sudo.")
        sys.exit(1)
    except Exception as e:
        print(f"Error starting IDS: {e}")
        sys.exit(1)

