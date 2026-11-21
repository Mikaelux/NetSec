import socket, threading, json, secrets, hmac
from urllib.parse import urlsplit, parse_qs
from http.cookies import SimpleCookie

REASONS = {200: "OK", 400: "Bad Request", 401: "Unauthorized",
           404: "Not Found", 405: "Method Not Allowed"}
SESSIONS = {}

cookie_password = "netsec"
def jresp(status, obj, extra=()):
    return (status, "application/json", json.dumps(obj).encode(), extra)

def session_user(headers):
    c = SimpleCookie()
    try:
        c.load(headers.get("cookie", ""))
    except Exception:
        return None
    m = c.get("sid")
    return SESSIONS.get(m.value) if m else None

def build_response(status, ctype, body:bytes) -> bytes:
    head = f"HTTP/1.1 {status} {REASONS[status]}\r\n"
    if ctype is not None:
        head += f"Content-Type: {ctype}\r\n"
    for h in extra:
        head += h + "\r\n"
    head += f"Content-Length: {len(body)}\r\n"
    head += "Connection: close\r\n\r\n"
    return head.encode() + body

def route(method, target, headers, body):
    parts = urlsplit(target)
    segments = parts.path.split("/")[1:]
    query = parse_qs(parts.query)
    match segments:
        case[""]:
            if method == "GET":
                return (200, "text/plain", b"OK")
        case["login"]:
            if method == "POST":
                text = json.load(body)
                username, password = text["user"], text["password"]
                if not user or not hmac.compare_digest(pw.encode(), PASSWORD.encode()):
                    return jresp(401, {"error": "unauthorized"})                
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = user
            cookie = f"Set-Cookie: sid={token}; Path=/; Secure; HttpOnly; SameSite=Lax"
            return jresp(200, {"ok": True}, extra=(cookie,))
        case["me"]:
            if method != "GET":
                return jresp(405, {"error": "method not allowed"})
            user = session_user(headers)
            if user is None:
                return jresp(401, {"error": "unauthorized"})
            return jresp(200, {"user": user})
    return jresp(404, {"error": "not found"})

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

        status, ctype, out, extra = route(method, target, headers, body)
        conn.sendall(build_response(status, ctype, out))
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("10.8.0.55", 8443))
    srv.listen()
    print("[listening] on 8443")
    try:
        while True:
            conn, addr = srv.accept()
            print(f"[accept] {addr}")
            t = threading.Thread(target=handle, args=(conn, addr), daemon=True).start()
    finally:
        srv.close()

if __name__ == "__main__":
    main()


