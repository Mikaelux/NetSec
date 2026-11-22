import socket
import threading
import re
MAX_LINE = 64 * 1024

store = dict()
store_lock = threading.Lock()

def dispatch(line:bytes) -> bytes:
    cmd, sep, text = line.partition(b" ")
    if cmd == b"ECHO":
        return text + b"\n"
    if cmd == b"PING":
        return b"PONG\n"
    if cmd == b"SET":
        key, _, value = text.partition(b" ")
        if not key or not value:
            return b"ERR\n"
        store.update({key: value})
        return b"OK\n"
    if cmd == b"GET":
        if not text:
            return b"ERR\n"
        a = store.get(text)
        if a is None:
            return b"NOT_FOUND\n"
        else:
            return a + b"\n"
    return b"ERR\n"
  

def handle(conn:socket.socket, addr):
    buf = b""
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            buf += data

            while True:
                line, sep, rest = buf.partition(b"\n")
                if not sep:
                    break
                buf = rest
                conn.sendall(dispatch(line))
            if len(buf) > MAX_LINE:
                break
    except(ConnectionResetError, BrokenPipeError):
        pass
    finally:
        conn.close()

def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("10.8.0.55", 9001))
    srv.listen()
    print("[listening] on 9001")
    try:
        while True:
            conn, addr = srv.accept()
            print(f"[accept] {addr}")
            t = threading.Thread(target=handle, args=(conn, addr), daemon=True).start()
    finally:
        srv.close()

if __name__ == "__main__":
    main()
#flag : netsec{0n3_l1n3_4t_4_t1m3_9a383bfb}
