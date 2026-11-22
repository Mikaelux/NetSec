import socket, threading, json, re
from urllib.parse import urlsplit, parse_qs

notepad = {}
nid = 1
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
        case["echo"]:
            if method != "GET":
                return (405, "text/plain", b"method not allowed")
            if "msg" not in query:
                return (400, "text/plain", b"missing msg")
            return(200, "application/json", json.dumps({"msg":query["msg"][0]}).encode())
        case["notes"]:
            if method != "POST":
                return (405, "text/plain", b"method not allowed")
            if headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                return(415, "text/plain", b"unsupported media type")
            try:
                data = json.loads(body)
            except ValueError:
                return(400, "text/plain", b"bad json")
            if not isinstance(data, dict):
                return (400, "text/plain", b"expected an object")
            text = data.get("text")
            if not isinstance(text, str):
                return (400, "text/plain", b"text must be a string")
            with notepad_lock:
                next_id = nid
                nid += 1
                notepad[next_id] = text
            return(201, "application/json", json.dumps({"id": next_id}).encode())

        case["notes", raw_id]:
            if method not in ("GET", "DELETE"):
                return (405, "text/plain", b"method not allowed")
            if not (raw_id.isascii() and raw_id.isdigit()):
                return (404, "text/plain", b"not found")
            note_id = int(raw_id)
            if method == "GET":
                with notepad_lock:
                    text = notepad.get(note_id)
                if text is None:
                    return (404, "text/plain", b"not found")
                return (200, "application/json", json.dumps({"id": note_id, "text": text}).encode())
            with notepad_lock:
                removed = notepad.pop(note_id, None)
            if removed is None:
                return (404, "text/plain", b"not found")
            return (204, None, b"")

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
    srv.bind(("10.8.0.55", 8080))
    srv.listen()
    print("[listening] on 8080")
    try:
        while True:
            conn, addr = srv.accept()
            print(f"[accept] {addr}")
            t = threading.Thread(target=handle, args=(conn, addr), daemon=True).start()
    finally:
        srv.close()

if __name__ == "__main__":
    main()

# netsec{1m_4_t34p0t_418_859780a3}
