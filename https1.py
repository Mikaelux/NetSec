import socket, threading, json, ssl, secrets
from urllib.parse import urlsplit, parse_qs

REASONS = {200: "OK", 201: "Created", 204: "No Content", 400: "Bad Request", 401: "Unauthorized",
           404: "Not Found", 405: "Method Not Allowed", 415: "Unsupported Media Type"}

sessions = {}
def build_response(status, ctype, body: bytes, sessionp = None) -> bytes:
    head = f"HTTP/1.1 {status} {REASONS[status]}\r\n"
    if ctype is not None:
        head += f"Content-Type: {ctype}\r\n"
    head += f"Content-Length: {len(body)}\r\n"
    if sessionp is not None:
        head+= f"Set-Cookie: session={sessionp}; Secure; HttpOnly\r\n"
    head += "Connection: close\r\n\r\n"
    return head.encode() + body


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("server.crt", "server.key")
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
        result = route(method, target, headers, body)
        status, ctype, out = result[:3]
        sid = result[3] if len(result) > 3 else None
        conn.sendall(build_response(status, ctype, out, sid))
    finally:
        conn.close()

def serve_client(conn, addr):
    try:
        tls = ctx.wrap_socket(conn, server_side=True)   # handshake, inside the thread
        handle(tls, addr)                               # HTTP on the TLS socket
    except (ssl.SSLError, OSError) as e:
        print("failed:", addr, e)
    finally:
        conn.close()

def route (method, target, headers, body):
    parts = urlsplit(target)
    segments = parts.path.split("/")[1:]
    query = parse_qs(parts.query)
    match segments:
        case[""]:
            if method == "GET":
                return(200, "text/plain", b"OK")
            else:
                return(405, "text/plain", b"undefined method")

        case["login"]:
            if method == "POST":
                data = json.loads(body)
                username = data["user"]
                password = data["password"]
                if password == "netsec":
                    sessid = secrets.token_urlsafe(32)
                    sessions[sessid] = username
                    return(200, "text/plain", b"Cookie", sessid)
                else:
                    return(401, "text/plain", b"Incorrect Password")
            else:
                return(405, "text/plain", b"undefined method")

        case["me"]:
            if method == "GET":
                if headers.get("cookie") is None:
                    return(401, "text/plain", b"No Valid Cookie")
                else:
                    for piece in headers.get("cookie").split(";"):
                        name, sep, value = piece.strip().partition("=")
                        if sep and name == "session":
                            if value not in sessions:
                                return(401, "text/plain", b"Not registered")
                            yourname = sessions[value]
                            respo = json.dumps({"user":yourname})
                            return (200, "application/json", respo.encode())
                return(401, "text/plain", b"Undefined Error")
            else:
                return(405, "text/plain", b"undefined method")
                         

                

def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("10.8.0.55", 8443))
    srv.listen()
    print("[listening] on 8443")
    while True:
        conn, addr = srv.accept()
        l = threading.Thread(target=serve_client, args=(conn, addr), daemon=True).start()
        print(f"[accept] {addr}")
       
if __name__ == "__main__":
    main()

