

from scapy.all import sniff, IP

def packet_callback(packet):
    if packet.haslayer(IP):
        print("=" * 50)
        print("Source IP      :", packet[IP].src)
        print("Destination IP :", packet[IP].dst)
        print("Protocol       :", packet[IP].proto)
        print("Packet Length  :", len(packet))

        if packet.haslayer("TCP"):
            print("Protocol Name  : TCP")
        elif packet.haslayer("UDP"):
            print("Protocol Name  : UDP")
        elif packet.haslayer("ICMP"):
            print("Protocol Name  : ICMP")

print("Starting Network Packet Sniffer...")
print("Press Ctrl + C to stop.\n")

sniff(prn=packet_callback, store=False)
