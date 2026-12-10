import asyncio
import hashlib

from hypercorn.asyncio import serve
from hypercorn.config import Config
#hypercorn is http3 compatible n mkaes things easier 
#nothing protocol specific in code 

NAMES = {"1.1": "HTTP/1.1", "2": "HTTP/2", "3": "HTTP/3"}


async def app(scope, receive, send):
    if scope["type"] != "http":
        return

    method = scope["method"]
    path = scope["path"]
    #split scope (message into useful parts)
    status = 404
    body = "not found"
    #default message response
    if method == "GET" and path == "/":
        status = 200
        body = "hello"

    elif method == "GET" and path == "/proto":
        status = 200
        body = NAMES[scope["http_version"]]

    elif method == "POST" and path == "/hash":
        sha = hashlib.sha256()
        #hasher object
        more = True
        while more:
            msg = await receive()
            sha.update(msg.get("body", b""))
            # update fills the hasher object, appends
            more = msg.get("more_body", False)
            #more_body is a spec used by ASGO to see if any more data is coming
        status = 200
        body = sha.hexdigest()
        #hashes, returns hash

    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [(b"content-type", b"text/plain")],
    })
    await send({"type": "http.response.body", "body": body.encode()})
    #these two are seaparetd cb of ASGI, the type here is
    #an ASGI idea that defineds the header and body (to show what can be split into pieces)

config = Config()
config.bind = ["0.0.0.0:4433"]
config.quic_bind = ["0.0.0.0:4433"]
config.certfile = "cert.pem"
config.keyfile = "key.pem"
config.alt_svc_headers = ['h3=":4433"']

asyncio.run(serve(app, config))
#flag netsec{UDP_bu7_w1th_f33l1ng5_3b3fa136}
