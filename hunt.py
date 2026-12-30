"""Task 3 helper, steps 2-5. Put this file in the kit's starter/ folder and run:
    python starter/hunt.py
"""
import csv
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median

from dnshunt import IST, Leases, open_text, parse_hq_line, registered_domain, shannon_entropy

KIT = Path(__file__).resolve().parent.parent
NET = KIT / "network"


def parse_depot(line):
    """Depot lines: 'date time key=value ...', already in IST."""
    try:
        words = line.split()
        v = dict(w.split("=", 1) for w in words[2:])
        ts = datetime.strptime(f"{words[0]} {words[1]}", "%Y-%m-%d %H:%M:%S.%f")
        if not all(v.get(k) for k in ("client", "qname", "qtype", "rcode")):
            return None
        return {"ts": ts.replace(tzinfo=IST), **v}
    except (ValueError, IndexError):
        return None


def save(name, header, rows):
    with open(KIT / name, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


leases = Leases(NET / "dhcp_leases.csv", NET / "assets.csv")


def host_at(ip, ts):
    if ip in leases.static:
        return leases.static[ip]
    for start, end, host in leases.leases.get(ip, []):
        if start <= ts < end:
            return host
    return f"unknown({ip})"


records, damaged, duplicates, seen = [], 0, 0, set()
for name, parser in (("dns-hq.jsonl.gz", parse_hq_line), ("dns-depots.log.gz", parse_depot)):
    with open_text(KIT / "logs" / name) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if (name, line) in seen:          # exact duplicate line
                duplicates += 1
                continue
            seen.add((name, line))
            r = parser(line)
            if r is None:
                damaged += 1
                continue
            r["qname"] = r["qname"].lower().rstrip(".")
            r["domain"] = registered_domain(r["qname"])
            r["host"] = host_at(r["client"], r["ts"])
            records.append(r)
records.sort(key=lambda r: r["ts"])
print(f"records: {len(records)}  damaged: {damaged}  duplicates removed: {duplicates}")

# Step 3: most asked domains, most active devices
for title, key, n, out in (("domains", "domain", 20, "top_domains.csv"),
                           ("devices", "host", 10, "top_devices.csv")):
    top = Counter(r[key] for r in records).most_common(n)
    save(out, [key, "queries"], top)
    print(f"\nTop {n} {title}:")
    for item, count in top:
        print(f"  {count:7d}  {item}")

# Step 4: remove known services (and internal names)
with open(NET / "known_services.csv", encoding="utf-8", newline="") as f:
    known = {r["domain"].lower().rstrip(".") for r in csv.DictReader(f)}
rest = [r for r in records
        if r["domain"] not in known and r["qname"] not in known
        and not r["qname"].endswith(".gcl.internal")]

groups = defaultdict(list)
for r in rest:
    groups[(r["host"], r["domain"])].append(r)
hosts_per_domain = defaultdict(set)
for host, dom in groups:
    hosts_per_domain[dom].add(host)

fmt = lambda t: f"{t.astimezone(IST):%Y-%m-%d %H:%M:%S}"
left = sorted(((h, d, len(g), len(hosts_per_domain[d]), fmt(g[0]["ts"]), fmt(g[-1]["ts"]))
               for (h, d), g in groups.items()), key=lambda x: -x[2])
save("unknown.csv", ["host", "domain", "queries", "devices_asking", "first_ist", "last_ist"], left)
print(f"\nAfter removing known services: {len(rest)} queries, {len(hosts_per_domain)} domains")

# Step 5a: same domain at regular gaps
beacons = []
for (host, dom), g in groups.items():
    # ignore repeats within 5 s (for example A and AAAA asked together)
    gaps = [s for a, b in zip(g, g[1:]) if (s := (b["ts"] - a["ts"]).total_seconds()) > 5]
    if len(gaps) < 20:
        continue
    m = median(gaps)
    regular = sum(abs(s - m) <= 0.1 * m for s in gaps) / len(gaps)
    if regular >= 0.7:
        beacons.append((host, dom, len(g), round(m, 1), round(regular * 100),
                        len(hosts_per_domain[dom]), fmt(g[0]["ts"]), fmt(g[-1]["ts"])))
beacons.sort(key=lambda x: (x[5], -x[4]))
save("regular.csv", ["host", "domain", "queries", "median_gap_s", "pct_regular",
                     "devices_asking", "first_ist", "last_ist"], beacons)
print("\nRegular timing (host, domain, queries, gap s, % regular, devices asking, first, last):")
for row in beacons[:15]:
    print(" ", *row)

# Step 5b: long, random-looking names
long_names = defaultdict(list)
for key, g in groups.items():
    for r in g:
        label = max(r["qname"].split("."), key=len)
        if len(label) >= 25 and shannon_entropy(label) >= 3.5:
            long_names[key].append(r)
odd = sorted(((h, d, len({r["qname"] for r in g}), max(len(r["qname"]) for r in g),
               fmt(g[0]["ts"]), fmt(g[-1]["ts"])) for (h, d), g in long_names.items()),
             key=lambda x: -x[2])
save("long_names.csv", ["host", "domain", "different_names", "longest", "first_ist", "last_ist"], odd)
print("\nLong random names (host, domain, different names, longest, first, last):")
for row in odd[:15]:
    print(" ", *row)