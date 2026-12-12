- To host an onion service, we run a normal web server to serve http content, alongside Tor to act as a proxy to the Tor network without exposing one's own ports or public IP.

- We need to configure the Tor daemon for the onion site and the client authorization, but any actual code is hosted on a normal http server. This configuration was ran on the following environment:
![My environment](screenshots/L5_env.png)

- The code for the server is hosted on [Code file](chal5_code.py), this writeup is dedicated to showing how the tor daemon was configured.


