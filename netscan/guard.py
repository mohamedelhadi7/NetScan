"""Spot someone pretending to be your router (ARP spoofing).

Devices on a network find each other by hardware address (MAC). Your computer keeps a small list,
the ARP table: "192.168.1.1, the router, is at AA:BB:CC:...". Nobody checks whether an answer is true.
An attacker on the same Wi-Fi can claim "I am 192.168.1.1", and your traffic then passes through them.

This leaves two traces that can be seen without touching anything:
  * the router's MAC address suddenly changes;
  * the router and another device share one MAC address.
"""
import time

from . import discovery


def check(table, gateway, known_mac=None, mine=()):
    """[{severity, title, detail}] for one look at the ARP table ({ip: mac})."""
    out, mac = [], table.get(gateway) if gateway else None
    if not mac:
        return out
    twins = sorted(ip for ip, m in table.items() if m == mac and ip != gateway and ip not in mine)
    changed = bool(known_mac) and mac != known_mac
    if changed:
        who = f" The same hardware also answers as {', '.join(twins[:4])}, which makes an attack much more likely." if twins else ""
        out.append({"severity": "critical", "title": f"The router {gateway} is suddenly a different device",
                    "detail": f"Its hardware address was {known_mac} and is now {mac}.{who} If you did not replace or restart the "
                              "router, somebody may be intercepting your traffic (ARP spoofing). Disconnect from this network, "
                              "and do not log in anywhere until it is explained."})
    elif twins:
        out.append({"severity": "medium", "title": f"The router {gateway} shares its hardware address with {', '.join(twins[:4])}",
                    "detail": "This happens in an ARP spoofing attack, and also on some networks where the router has several "
                              "addresses. Compare the address with the sticker on your router."})
    return out


def look(trusted):
    """(router ip, its MAC now, alerts). `trusted` = {router ip: MAC seen first}"""
    gateway = discovery.default_gateway()
    if gateway:
        discovery.tcp_alive(gateway)            # makes the system refresh its entry
    table = discovery.arp_table()
    return gateway, table.get(gateway), check(table, gateway, trusted.get(gateway), {discovery.local_ip()})


def stand_by(seconds, state, alert, every=15):
    """Wait, and look at the router every few seconds meanwhile. `state` remembers {router ip: trusted MAC}
    and which alerts were already shown, so each one is shown once."""
    end = time.monotonic() + seconds
    while True:
        gateway, mac, found = look(state["macs"])
        if gateway and mac:
            state["macs"].setdefault(gateway, mac)
        for a in found:
            if (a["title"], mac) not in state["shown"]:
                state["shown"].add((a["title"], mac))
                alert(a)
        left = end - time.monotonic()
        if left <= 0:
            return
        time.sleep(min(every, left))
