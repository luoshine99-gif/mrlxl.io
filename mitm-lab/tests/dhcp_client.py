#!/usr/bin/env python3
"""
隔离 DHCP 自检客户端。

验证：
  1. dhcp-host 中登记的 MAC 能完成 DISCOVER -> OFFER -> REQUEST -> ACK；
  2. 拿到的地址等于预期地址；
  3. ACK 中 option 3 (router) 和 option 6 (dns-server) 指向测试服务器；
  4. 未登记的 MAC 完全收不到 OFFER/ACK。

需要 root（或 CAP_NET_RAW）。通常由 netns_dhcp_test.sh 在用户命名空间内调用。
"""
import argparse
import socket
import sys
import time

try:
    from scapy.all import (
        BOOTP,
        DHCP,
        Ether,
        IP,
        UDP,
        AsyncSniffer,
        conf,
        mac2str,
        sendp,
    )
except ImportError:
    print("缺少 scapy: sudo apt install python3-scapy", file=sys.stderr)
    sys.exit(2)

conf.checkIPaddr = False
conf.verb = 0

MSG = {1: "discover", 2: "offer", 3: "request", 4: "decline", 5: "ack", 6: "nak"}
XID_KNOWN = 0x1111
XID_UNKNOWN = 0x2222


def msg_type(pkt):
    for item in pkt[DHCP].options:
        if isinstance(item, tuple) and item[0] == "message-type":
            value = item[1]
            return MSG.get(value, value) if isinstance(value, int) else value
    return None


def opt(pkt, name):
    for item in pkt[DHCP].options:
        if isinstance(item, tuple) and item[0] == name:
            return item[1]
    return None


def ipstr(value):
    if isinstance(value, bytes):
        try:
            return socket.inet_ntoa(value)
        except OSError:
            return None
    return value


def build_discover(mac, xid):
    return (
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(chaddr=mac2str(mac), xid=xid, flags=0x8000)
        / DHCP(options=[("message-type", "discover"), "end"])
    )


def build_request(mac, xid, ip, server_id):
    opts = [("message-type", "request"), ("requested_addr", ip)]
    if server_id:
        opts.append(("server_id", server_id))
    opts.append("end")
    return (
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(chaddr=mac2str(mac), xid=xid, flags=0x8000)
        / DHCP(options=opts)
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface", default="veth1")
    parser.add_argument("--known-mac", default="02:00:00:00:00:01")
    parser.add_argument("--unknown-mac", default="02:00:00:00:00:02")
    parser.add_argument("--expected-ip", default="10.9.9.50")
    parser.add_argument("--server-ip", default="10.9.9.1")
    args = parser.parse_args()

    clients = {XID_KNOWN: args.known_mac, XID_UNKNOWN: args.unknown_mac}
    offers, acks = {}, {}

    def handle(pkt):
        if BOOTP not in pkt or DHCP not in pkt:
            return
        xid = pkt[BOOTP].xid
        if xid not in clients:
            return
        kind = msg_type(pkt)
        if kind == "offer":
            offers[xid] = pkt
        elif kind == "ack":
            acks[xid] = pkt

    sniffer = AsyncSniffer(
        iface=args.iface,
        filter="udp and (port 67 or port 68)",
        prn=handle,
        store=False,
    )
    sniffer.start()
    time.sleep(0.3)

    for xid, mac in clients.items():
        sendp(build_discover(mac, xid), iface=args.iface, verbose=False)
    time.sleep(1.5)

    if XID_KNOWN in offers:
        offer = offers[XID_KNOWN]
        server_id = ipstr(opt(offer, "server_id"))
        sendp(
            build_request(
                args.known_mac, XID_KNOWN, offer[BOOTP].yiaddr, server_id
            ),
            iface=args.iface,
            verbose=False,
        )
    time.sleep(1.5)
    sniffer.stop()

    errors = []
    known_offer = offers.get(XID_KNOWN)
    known_ack = acks.get(XID_KNOWN)

    if known_offer is None:
        errors.append("登记 MAC 未收到 OFFER")
    elif known_offer[BOOTP].yiaddr != args.expected_ip:
        errors.append(
            f"登记的 OFFER 地址为 {known_offer[BOOTP].yiaddr}，预期 {args.expected_ip}"
        )

    if known_ack is None:
        errors.append("登记 MAC 未收到 ACK")
    else:
        if known_ack[BOOTP].yiaddr != args.expected_ip:
            errors.append(
                f"ACK 地址为 {known_ack[BOOTP].yiaddr}，预期 {args.expected_ip}"
            )
        router = ipstr(opt(known_ack, "router"))
        dns = ipstr(opt(known_ack, "name_server")) or ipstr(
            opt(known_ack, "dns-server")
        )
        if router != args.server_ip:
            errors.append(f"ACK router={router}，预期 {args.server_ip}")
        if dns != args.server_ip:
            errors.append(f"ACK dns-server={dns}，预期 {args.server_ip}")

    if XID_UNKNOWN in offers or XID_UNKNOWN in acks:
        errors.append("未登记 MAC 收到了不应有的 OFFER/ACK")

    unknown_offer = offers.get(XID_UNKNOWN)
    unknown_ack = acks.get(XID_UNKNOWN)
    print(
        "known_offer=%s known_ack=%s unknown_offer=%s unknown_ack=%s"
        % (
            known_offer[BOOTP].yiaddr if known_offer else None,
            known_ack[BOOTP].yiaddr if known_ack else None,
            unknown_offer[BOOTP].yiaddr if unknown_offer else None,
            unknown_ack[BOOTP].yiaddr if unknown_ack else None,
        )
    )

    if errors:
        for err in errors:
            print(f"[FAIL] {err}")
        return 1
    print("[PASS] 登记 MAC 完成 DORA，router/DNS 正确；未登记 MAC 被忽略")
    return 0


if __name__ == "__main__":
    sys.exit(main())
