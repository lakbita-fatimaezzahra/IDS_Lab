"""PCAP -> flux avec les memes caracteristiques que l'entrainement (approximation)."""
import sys
from collections import deque
import pandas as pd
from scapy.all import PcapReader, IP, TCP, UDP, ICMP

SERVICES = {20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain_u",
            80: "http", 8000: "http", 110: "pop_3", 123: "ntp_u", 135: "private",
            137: "netbios_ns", 139: "netbios_ssn", 143: "imap4", 443: "http_443", 445: "private"}
TIMEOUT = 60

def new_flow(p, proto, sport, dport):
    return dict(start=float(p.time), last=float(p.time), src=p[IP].src, dst=p[IP].dst, proto=proto,
                sport=sport, dport=dport, src_bytes=0, dst_bytes=0, syn=False, synack=False,
                rst_src=False, rst_dst=False, fin=False)

def read_flows(path):
    active, done = {}, []
    with PcapReader(path) as pcap:
        for p in pcap:
            if IP not in p: continue
            if TCP in p: proto, sport, dport, payload = "tcp", p[TCP].sport, p[TCP].dport, p[TCP].payload
            elif UDP in p: proto, sport, dport, payload = "udp", p[UDP].sport, p[UDP].dport, p[UDP].payload
            elif ICMP in p:
                if p[ICMP].type not in (0, 8): continue
                proto, sport, dport, payload = "icmp", 0, 0, p[ICMP].payload
            else: continue
            key = (proto, frozenset([(p[IP].src, sport), (p[IP].dst, dport)]))
            f = active.get(key)
            new_syn = TCP in p and int(p[TCP].flags) & 0x12 == 0x02
            if f and (float(p.time) - f["last"] > TIMEOUT or (new_syn and (f["fin"] or f["rst_dst"] or f["rst_src"]))):
                done.append(active.pop(key)); f = None
            if f is None:
                f = active[key] = new_flow(p, proto, sport, dport)
            fwd = p[IP].src == f["src"]
            # longueur applicative reelle (sans le bourrage Ethernet)
            hdr = p[IP].ihl * 4 + (p[TCP].dataofs * 4 if TCP in p else 8)
            f["src_bytes" if fwd else "dst_bytes"] += max(p[IP].len - hdr, 0)
            f["last"] = float(p.time)
            if TCP in p:
                fl = int(p[TCP].flags)
                if fl & 0x02:
                    f["synack" if fl & 0x10 else "syn"] = True
                if fl & 0x04: f["rst_src" if fwd else "rst_dst"] = True
                if fl & 0x01: f["fin"] = True
    return sorted(done + list(active.values()), key=lambda f: f["start"])

def tcp_flag(f):
    if f["proto"] != "tcp": return "SF"
    if f["syn"] and not f["synack"]: return "REJ" if f["rst_dst"] else "S0"
    if f["rst_src"]: return "RSTO"
    if f["rst_dst"]: return "RSTR"
    if f["fin"]: return "SF"
    return "S1" if f["synack"] else "OTH"

def service(f):
    if f["proto"] == "icmp": return "eco_i"
    s = SERVICES.get(f["dport"], "private" if f["proto"] == "udp" else "other")
    return s

def rate(items, cond):
    return round(sum(map(cond, items)) / len(items), 2) if items else 0.0

def features(flows):
    rows, recent, hosts = [], deque(), {}
    for f in flows:
        f["flag"], f["service"] = tcp_flag(f), service(f)
        recent.append(f)
        while f["start"] - recent[0]["start"] > 2: recent.popleft()      # fenetre 2 s
        h = hosts.setdefault(f["dst"], deque(maxlen=255)); h.append(f)   # 255 connexions
        same_host = [g for g in recent if g["dst"] == f["dst"]]
        rows.append(dict(
            time=f["start"], src=f["src"], dst=f["dst"], dport=f["dport"],
            protocol_type=f["proto"], service=f["service"], flag=f["flag"],
            duration=int(f["last"] - f["start"]), src_bytes=f["src_bytes"], dst_bytes=f["dst_bytes"],
            land=int(f["src"] == f["dst"] and f["sport"] == f["dport"]),
            count=len(same_host), srv_count=sum(g["service"] == f["service"] for g in recent),
            serror_rate=rate(same_host, lambda g: g["flag"] == "S0"),
            rerror_rate=rate(same_host, lambda g: g["flag"] == "REJ"),
            same_srv_rate=rate(same_host, lambda g: g["service"] == f["service"]),
            diff_srv_rate=rate(same_host, lambda g: g["service"] != f["service"]),
            dst_host_count=len(h), dst_host_srv_count=sum(g["service"] == f["service"] for g in h)))
    return pd.DataFrame(rows)

if __name__ == "__main__":
    df = features(read_flows(sys.argv[1]))
    df.to_csv("flux.csv", index=False)
    print(len(df), "flux -> flux.csv")