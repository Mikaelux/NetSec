import socket
import struct
import zlib

HOST = "10.8.0.55"
PORT = 9101

CMD_HANDLE = "0x0025"
UNLOCK_OPCODE = 0x01  # Capture only needs 0x01 looks like, tried apture only needs 0x01 looks like, tried alternaint g0x01 0x02, no issue there
KEY11 = bytes.fromhex("8433dc89c21679e9d9b532")

START_COUNTER = 0x0200


def build_frame(challenge_hex: str, counter: int) -> str:
    challenge = bytes.fromhex(challenge_hex)
    plain_header = struct.pack("<BH", UNLOCK_OPCODE, counter) + challenge

    crc = zlib.crc32(plain_header)
    plain_11 = plain_header + struct.pack("<I", crc)

    cipher_11 = bytes(p ^ k for p, k in zip(plain_11, KEY11))
    return cipher_11.hex()


def main():
    counter = START_COUNTER
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen(5)
        print(f"Listening on {HOST}:{PORT}...")

        while True:
            conn, addr = srv.accept()
            with conn:
                raw = conn.recv(1024).decode(errors="replace").strip()
                parts = raw.split()
                if len(parts) >= 3 and parts[0] == "NOTIFY":
                    challenge_hex = parts[2]
                    counter += 1
                    frame_hex = build_frame(challenge_hex, counter)
                    line = f"WRITE {CMD_HANDLE} {frame_hex}\n"
                    conn.sendall(line.encode())
                    print(f"[{addr}] -> {line.strip()} (counter={counter:#06x})")


if __name__ == "__main__":
    main()

#netsec{cr32_1s_n0t_4_m4c_44e273cb}
#netsec{cr32_1s_n0t_4_m4c_58202781}
#netsec{cr32_1s_n0t_4_m4c_f6fc0a7b}
#ran multiple times for testing, these are both obtained flagds
