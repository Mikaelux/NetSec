import socket, threading, json
from urllib.parse import urlsplit, parse_qs

notepad = {}
nid = ""
notepad_lock = threading.Lock()

REASONS = {200: "OK", 201: "Created", 204: "No Content", 400: "Bad Request",
           404: "Not Found", 405: "Method Not Allowed", 415: "Unsupported Media Type"}

def build_response(status, ctype, body: bytes) -> bytes:
    head = f"HTTP/1.1 {status} {REASONS[status]}\r\n"
    if ctype is not None:
        head += f"Content-Type: {ctype}\r\n"
    head += f"Content-Length: {len(body)}\r\n"
    head += "Connection: close\r\n\r\n"
    return head.encode() + body

def route(method, target, headers, body):
    global nid
    parts = urlsplit(target)
    segments = parts.path.split("/")[1:]
    query = parse_qs(parts.query)
    match segments:
        case[""]:
            if method == "GET":
                return(200, "text/plain" , b"OK")
            return (405, "text/plain", b"method not allowed")
        case["claim"]:
            if method == "POST":
                text = body.decode("utf-8", "replace").strip()
                with notepad_lock:
                    nid = text
                return(200, "text/plain", b"token received and stored")
            if method == "GET":
                with notepad_lock:
                    l_token = nid
                return(200, "text/plain", l_token.encode())

        case _:
            return (404, "text/plain", b"not found")

def handle(conn: socket.socket, addr):
    buf = b""
    try:
        while b"\r\n\r\n" not in buf:
            data = conn.recv(4096)
            if not data:
                return
            buf += data

        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")

        method, target, version = lines[0].split(" ", 2)
        headers = {}
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        length = int(headers.get("content-length", "0"))
        body = rest
        while len(body) < length:
            data = conn.recv(4096)
            if not data:
                return
            body += data
        body = body[:length]

        status, ctype, out = route(method, target, headers, body)
        conn.sendall(build_response(status, ctype, out))
    finally:
        conn.close()

def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 8090))
    srv.listen()
    print("[listening] on 8090")
    try:
        while True:
            conn, addr = srv.accept()
            print(f"[accept] {addr}")
            t = threading.Thread(target=handle, args=(conn, addr), daemon=True).start()
    finally:
        srv.close()

if __name__ == "__main__":
    main()

#netsec{h1dd3n_bu7_n0t_f0rg0tt3n_f01eeef0}
