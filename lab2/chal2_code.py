import subprocess

PCAP = "/home/arian/Downloads/capture-8(13).pcap"
JA4 = "t13d1516h2_8daaf6152771_9829734ff3cf"

out = subprocess.check_output([
    "tshark", "-r", PCAP, "-Y", f'tls.handshake.ja4 == "{JA4}"',
    "-T", "fields",
    "-e", "tcp.stream",
    "-e", "tls.handshake.extensions_server_name",
], text=True)

hits = dict(line.split("\t") for line in out.splitlines())
for sni in hits.values():
    print(sni)
print("netsec{" + "".join(s.split(".")[0] for s in hits.values()) + "}")
