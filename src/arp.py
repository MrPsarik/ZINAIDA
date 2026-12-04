"""ARP poisoning - based on our Lab1 mitm.py."""
import time
from scapy.all import getmacbyip

IFACE = "eth0"


def get_mac(ip):
    return getmacbyip(ip)


def poison(target_ip, spoof_ip):
    pass


def restore(victim_ip, server_ip):
    pass


def run(victim_ip, server_ip):
    while True:
        poison(victim_ip, server_ip)
        poison(server_ip, victim_ip)
        time.sleep(2)


if __name__ == "__main__":
    victim = input("victim ip: ")
    server = input("server ip: ")
    run(victim, server)
