- JA4 is a ClientHello ID, it uses the protocol, the first 12 hex digits of the cipher suites SHA-256 and the same hash on the extensions in order. 
- The malware we're supposed to detect is first identified by the server name, and while its able to reach other domains and can run on multiple devices with different browsers, we can fingerprint it using the JA4 which is built through the TLS library inside the malware itseld.
![initial capture](screenshots/L2_initial_capture.png)
- We add the ja4 value as a column for easy filtering, and search for the C2 server through the tls.handshake.extensions_server_name field.
![filter](screenshots/L2_filter.png)
- Filtering by the C2 server's ja4 immediately gives us the necessary 8 packets, so we can use a [script](chal2_code.py) to combine the SNI in capture order (frame.number in ascending order)
![final result frames](screenshots/L2_final_filter.png)

- The flag is netsec{ae3d8936b9c27ef84ccb51bf400c06b3affdb8dd97b4e0bd}

