import socket, threading, json, ssl, secrets, select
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
        head += f"Set-Cookie: session={sessionp}; Path=/; Secure; HttpOnly; SameSite=Strict\r\n"
    head += "Connection: close\r\n\r\n"
    return head.encode() + body

def make_ctx(reauire_client_cert: bool):
    ctx= ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("server.crt", "server.key")
    if reauire_client_cert:
         ctx.verify_mode = ssl.CERT_REQUIRED
         ctx.load_verify_locations("ca.crt")
    return ctx
 
ctx8443 = make_ctx(False)
ctx8444 = make_ctx(True)

def handle(conn: socket.socket, addr, client_cn=None):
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
        result = route(method, target, headers, body, client_cn)
        status, ctype, out = result[:3]
        sid = result[3] if len(result) > 3 else None
        conn.sendall(build_response(status, ctype, out, sid))
    finally:
        conn.close()

def get_cn(cert_dict):
    if not cert_dict:
        return None
    for rdn in cert_dict.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None

def serve_client(conn, addr, ctx, port):
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
        print("[handshake ok]", addr, port)
        client_cn = None
        if ctx is ctx8444:
            peer_cert = tls.getpeercert()
            client_cn = get_cn(peer_cert)
            print("[client_cn]", client_cn)
        handle(tls, addr, client_cn)
        print("[handled]", addr)
    except Exception as e:
        import traceback
        print("failed:", addr, repr(e))
        traceback.print_exc()
    finally:
        try:
            conn.close()
        except OSError:
            pass

def route (method, target, headers, body, client_cn):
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
        case["whoami"]:
            if method == "GET":
                if client_cn is None:
                    return (401, "text/plain", b"No client CN found")
                return(200, "text/plain", client_cn.encode())
            else:
                return(405, "text/plain", b"undefined method")
                         

                
PORT_CTX = {8443: ctx8443, 8444: ctx8444}
sockets = []
def main():
    try:
        for port, ctx in PORT_CTX.items():
            addr=("10.8.0.55", port)
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(addr)
            srv.listen(5)
            sockets.append(srv)
            print(f"[listening] on {port}")
        sock_ctx = {s: PORT_CTX[s.getsockname()[1]] for s in sockets}

        while True:
            readable, _, _ = select.select(sockets, [], [])
            for srv in readable:
                conn, addr = srv.accept()
                ctx = sock_ctx[srv]
                port = srv.getsockname()[1]
                threading.Thread(target=serve_client, args=(conn, addr, ctx, port), daemon=True).start()
    except  ssl.SSLError as e:
        print(f"[tls failed] {addr} reason={getattr(e, 'reason', None)}")
    except Exception:
        traceback.print_exc()
    except KeyboardInterrupt:
        for srv in sockets:
            srv.close()

if __name__ == "__main__":
    main()
#netsec{mTLS_wh0_4r3_y0u_27251fe0}
