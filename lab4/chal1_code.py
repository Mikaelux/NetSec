import subprocess
import sys

pcap = 'capture-8(5).pcap'
aas = ['0xe95fa455']
handle = '0x0030'
aa_filter = " || ".join(f"btle.access_address=={aa}" for aa in aas)
flt = f"({aa_filter}) && btatt.opcode==0x1b && btatt.handle=={handle}"

out = subprocess.check_output(
    ["tshark", "-r", pcap, "-Y", flt, "-T", "fields", "-e", "btatt.value"]
).decode().split()

pieces = {}
for line in out:
    b = bytes.fromhex(line.replace(":", ""))
    if len(b) < 2:
        continue
    seq = int.from_bytes(b[:2], "little")
    pieces[seq] = b[2:]  # dict dedupes repeated seqs

if not pieces:
    sys.exit("no notifications matched, check AA / handle")

keys = sorted(pieces)
missing = sorted(set(range(keys[0], keys[-1] + 1)) - set(keys))
print(f"[*] {len(out)} notifications, {len(keys)} unique seqs, missing: {missing}", file=sys.stderr)

print(b"".join(pieces[k] for k in keys).decode(errors="replace"))
