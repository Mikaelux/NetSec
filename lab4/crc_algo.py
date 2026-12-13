import zlib

data = bytes.fromhex("01 73 01 c6 1a 5d 07")

crc = zlib.crc32(data)

print(hex(crc))
print(crc.to_bytes(4, "little").hex())
