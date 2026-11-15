"""Static knowledge base: severity weights and vendor prefixes. The big port
and vulnerability libraries live in the db/ folder.

Everything here is plain data so the scanning logic stays easy to read.
"""

from .db.ports import CATEGORIES, PORTS, PROBE_PORTS, SERVICES, SILENT, TOP_PORTS  # noqa: F401  (the big library)

SEVERITIES = ["critical", "high", "medium", "low", "info"]
WEIGHTS = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}

# First 3 bytes of a MAC address identify the manufacturer (best effort, small list)
OUI = {
    "B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",
    "005056": "VMware", "000C29": "VMware", "080027": "VirtualBox",
    "525400": "QEMU/KVM", "00155D": "Microsoft Hyper-V", "00163E": "Xen",
    "0242AC": "Docker", "001788": "Philips Hue", "001A11": "Google",
    "F4F5D8": "Google", "3C5AB4": "Google", "001B63": "Apple", "ACDE48": "Apple",
    "F01898": "Apple", "3C22FB": "Apple", "50C7BF": "TP-Link", "F4F26D": "TP-Link",
    "14CC20": "TP-Link", "C025E9": "TP-Link", "B0BE76": "TP-Link",
    "00E04C": "Realtek", "001E58": "D-Link", "1C7EE5": "D-Link", "002401": "D-Link",
    "44D9E7": "Ubiquiti", "24A43C": "Ubiquiti", "FCECDA": "Ubiquiti",
    "4C5E0C": "MikroTik", "64D154": "MikroTik", "000C42": "MikroTik", "488F5A": "MikroTik",
    "286C07": "Xiaomi", "640980": "Xiaomi", "009EC8": "Xiaomi",
    "00E0FC": "Huawei", "00259E": "Huawei", "001E10": "Huawei",
    "18FE34": "Espressif (IoT)", "240AC4": "Espressif (IoT)", "5CCF7F": "Espressif (IoT)",
    "001132": "Synology", "00089B": "QNAP", "008077": "Brother", "001BA9": "Brother",
    "000048": "Epson", "001E0B": "HP", "3CD92B": "HP", "00044B": "NVIDIA",
    "001CC0": "Intel", "001B21": "Intel", "0023AE": "Dell", "001422": "Dell", "B8AC6F": "Dell",
}
