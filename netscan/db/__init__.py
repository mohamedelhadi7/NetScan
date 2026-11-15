"""NetScan's offline knowledge base (ports and vulnerabilities)."""


def stats():
    from .ports import PORTS, SERVICES
    from .vulns import PRESENCE, PRODUCTS, VULNS
    cves = {v["cve"] for v in VULNS if v["cve"]} | {c for p in PRESENCE for c in p["cves"]}
    return {"ports": len(PORTS), "risky_services": len(SERVICES), "products": len(PRODUCTS) + len(PRESENCE),
            "cves": len(cves), "kev": sum(1 for v in VULNS if v["kev"]), "eol": sum(1 for v in VULNS if not v["cve"])}


def summary_line():
    s = stats()
    return (f"library: {s['ports']} ports, {s['risky_services']} risky-service rules, {s['products']} products, "
            f"{s['cves']} CVEs ({s['kev']} flagged actively exploited), {s['eol']} end-of-life rules")
