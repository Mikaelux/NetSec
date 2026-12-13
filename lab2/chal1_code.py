import re, subprocess, sys
NAT_IP = "198.51.100.7"
TOLERANCE = 500
file = '/home/arian/Downloads/capture-8(12).pcap' 

#relevant fields, stream, time for calc, tsval, req method, uri, line to sort anchor

fields = ["tcp.stream", "frame.time_epoch", "tcp.options.timestamp.tsval",
          "http.request.method", "http.request.uri", "http.request.line"]
cmd = ["tshark", "-r", file, "-Y", f"ip.src == {NAT_IP} && tcp",
       "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=|"]
for f in fields:
    cmd += ["-e", f]
out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout

#first is for the syn, pieces for the X(men)-trace, anchors for our admin guy 
first, pieces, anchors = {}, {}, set()
for row in out.splitlines():
    stream, time, tsval, method, uri, lines = (row.split("\t") + [""] * 6)[:6]
    stream = int(stream)
    if tsval:
        first.setdefault(stream, (float(time), int(tsval))) #usually the syn guy if its the first of a stream
    if "POST" in method.split("|") and "/admin/login" in uri.split("|"):
        anchors.add(stream)
    for n, part in re.findall(r"X-Trace:\s*([1-8])-([0-9a-fA-F]{6})", lines, re.I):
        pieces.setdefault(stream, []).append((int(n), part))
 
anchor = anchors.pop()
t0, ts0 = first[anchor]
 

samples = [r.split("\t") for r in out.splitlines()]
last_t, last_ts = max((float(r[1]), int(r[2])) for r in samples
                      if int(r[0]) == anchor and r[2]) #sample t values to get frequency, if stream is the same as the acnhor, and tsval exists 

if last_t == t0:
    sys.exit("Anchor connection too short to estimate the clock rate")
raw_hz = (last_ts - ts0) / (last_t - t0) #delta for freq 
hz = min((100, 250, 1000), key=lambda h: abs(h - raw_hz)) #gotta be one of those guysm
print(f"Anchor stream {anchor}: measured {raw_hz:.1f} Hz, using {hz} Hz")
 
def distance(stream):
    t, ts = first[stream]
    d = (ts - ts0 - round(hz * (t - t0))) % 2**32
    return d - 2**32 if d >= 2**31 else d
#measures the difference between two offsets, so we can check if they'd realistically belong
# to the same device based on our TOLERANCE (random small ms number)

mine = sorted(s for s in first if abs(distance(s)) <= TOLERANCE) #stream numbers for firsts that fit in 
others = [abs(distance(s)) for s in first if s not in mine]
print(f"{len(mine)} of {len(first)} connections are on the admin line")
print(f"worst {max(abs(distance(s)) for s in mine)} ticks")
if others:
    print(f"Closest no: {min(others)} ticks")
print("tcpstream in {" + ", ".join(map(str, mine)) + "}")
 

token = {}
for s in mine:
    for n, part in pieces.get(s, []):
        print(f"  stream {s:>4}  piece {n}-{part}")
        token.setdefault(n, set()).add(part)
 
missing = [n for n in range(1, 9) if n not in token]
clashes = {n: v for n, v in token.items() if len(v) > 1}
if missing or clashes:
    sys.exit(f"cissing: {missing}  conflicting: {clashes}")
print("\nnetsec{" + "".join(token[n].pop() for n in range(1, 9)) + "}")
 

