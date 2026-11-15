"""Optional online mode (--online): check detected software against the two
biggest public vulnerability databases.

  NVD  (National Vulnerability Database, run by NIST, USA) - every published
       CVE, over 300,000, with severity scores. We ask it: "which CVEs affect
       product X at version Y?" using its official API.
  KEV  (Known Exploited Vulnerabilities, run by CISA, USA) - the list of CVEs
       that attackers are actually using. Anything on it should be fixed first.

Only product names and version numbers are sent (e.g. "apache http_server
2.4.49"), never IP addresses or anything about your network. Answers are
cached in ~/.netscan so repeated scans are fast and work offline later.
"""
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_DIR = os.path.join(os.path.expanduser("~"), ".netscan")
KEV_MAX_AGE = 24 * 3600          # refresh the KEV list once a day
NVD_MAX_AGE = 7 * 24 * 3600      # refresh product lookups once a week
UA = {"User-Agent": "NetScan-audit/1.0 (educational network auditor)"}

_last_nvd_call = [0.0]


def _cache_path(name):
    os.makedirs(CACHE_DIR, exist_ok=True)
    return os.path.join(CACHE_DIR, name)


def _get_json(url, headers=None, timeout=30):
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def load_kev(log=print):
    """Return {cve_id: {name, date_added, ransomware}} from CISA's KEV list."""
    path = _cache_path("kev.json")
    data = None
    if os.path.exists(path) and time.time() - os.path.getmtime(path) < KEV_MAX_AGE:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    else:
        try:
            data = _get_json(KEV_URL)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
        except (OSError, ValueError, urllib.error.URLError) as err:
            log(f"      could not download the CISA KEV list ({err}); using cached copy if any")
            if os.path.exists(path):
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
    if not data:
        return {}
    return {v["cveID"]: {"name": v.get("vulnerabilityName", ""), "date_added": v.get("dateAdded", ""),
                         "ransomware": v.get("knownRansomwareCampaignUse", "") == "Known"}
            for v in data.get("vulnerabilities", [])}


def _severity(score):
    if score is None:
        return "medium"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _parse_cve(item):
    cve = item.get("cve", {})
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score = None
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        if metrics.get(key):
            score = metrics[key][0].get("cvssData", {}).get("baseScore")
            break
    return {"cve": cve.get("id", ""), "cvss": score, "severity": _severity(score), "summary": desc[:300],
            "year": int(cve.get("published", "0000")[:4] or 0)}


def nvd_lookup(cpe, version, log=print):
    """All CVEs that NVD says affect cpe 'vendor:product' at this version."""
    key = f"{cpe}:{version}".replace(":", "_").replace("/", "_")
    path = _cache_path(f"nvd_{key}.json")
    if os.path.exists(path) and time.time() - os.path.getmtime(path) < NVD_MAX_AGE:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    api_key = os.environ.get("NVD_API_KEY")
    # NVD allows 5 requests / 30 s without a key, 50 / 30 s with a free key
    wait = (0.7 if api_key else 6.5) - (time.time() - _last_nvd_call[0])
    if wait > 0:
        time.sleep(wait)
    vendor, product = cpe.split(":")
    params = urllib.parse.urlencode({"virtualMatchString": f"cpe:2.3:a:{vendor}:{product}:{version}",
                                     "resultsPerPage": 2000})
    try:
        _last_nvd_call[0] = time.time()
        data = _get_json(f"{NVD_URL}?{params}", {"apiKey": api_key} if api_key else None, timeout=60)
    except (OSError, ValueError, urllib.error.URLError) as err:
        log(f"      NVD lookup failed for {cpe} {version}: {err}")
        return None
    result = [_parse_cve(v) for v in data.get("vulnerabilities", [])
              if v.get("cve", {}).get("vulnStatus") != "Rejected"]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f)
    return result


def nvd_version(product, version):
    """NVD writes OpenSSH '9.6p1' as version '9.6'."""
    return version.split("p")[0] if product == "openssh" else version


def enrich(hosts, log=print):
    """Add online knowledge to the findings of every host. Returns stats."""
    from .checks import finding
    kev = load_kev(log)
    log(f"      CISA KEV list: {len(kev)} actively exploited CVEs loaded")
    stats = {"kev": len(kev), "lookups": 0, "new_cves": 0}
    done = {}
    for h in hosts:
        for svc in h["ports"]:
            for prod in svc.get("products", []):
                if not prod.get("cpe") or not prod.get("version"):
                    continue
                k = (prod["cpe"], nvd_version(prod["id"], prod["version"]))
                if k not in done:
                    log(f"      NVD: looking up {prod['name']} {prod['version']}...")
                    done[k] = nvd_lookup(*k, log=log)
                    stats["lookups"] += 1
                cves = done[k]
                if not cves:
                    continue
                known = {c["cve"] for f in h["findings"] for c in f["cves"]}
                extra = [c for c in cves if c["cve"] not in known]
                if not extra:
                    continue
                for c in extra:
                    c["kev"] = c["cve"] in kev
                    c["title"] = c["summary"][:140]
                extra.sort(key=lambda c: (not c["kev"], -(c["cvss"] or 0)))
                worst = extra[0]
                n_kev = sum(c["kev"] for c in extra)
                sev = "critical" if n_kev and (worst["cvss"] or 0) >= 7 else worst["severity"]
                stats["new_cves"] += len(extra)
                h["findings"].append(finding(
                    sev, f"NVD lists {len(extra)} more CVE(s) for {prod['name']} {prod['version']}"
                    + (f", {n_kev} actively exploited" if n_kev else ""),
                    f"The worst one is {worst['cve']} (CVSS {worst['cvss']}): {worst['summary']}",
                    f"Update {prod['name']} to the latest version from the vendor.", svc["port"],
                    category="vulnerable-software", confidence="likely", cves=extra[:25], product=f"{prod['name']} {prod['version']}"))
    for h in hosts:  # mark any CVE that CISA says is being exploited
        for f in h["findings"]:
            for c in f["cves"]:
                if c["cve"] in kev:
                    c["kev"] = True
                    if kev[c["cve"]]["ransomware"]:
                        c["ransomware"] = True
    return stats
