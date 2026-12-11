- The challenge consists of recovering a passphrase to decrypt the traffic on the Acme-WiFi network.
The WiFi network is a WiFi security mode that uses a single shared passphrase to authenticate traffic and AES encryption to protect it, the protocol derives a PMK from the passphrase using the following formula:
$$
\text{PMK} = \text{PBKDF2-HMAC-SHA1}(\text{passphrase},\ \text{ESSID},\ 4096,\ 256\text{ bits})
$$
A mic is obtained through deriving a subkey KCK from the PTK and used as a checksum to verify integrity.
- With access to the EAPOL handshake messages we have access to the unencrypted MIC, the nonces, the ESSID and the MAC addresses of the AP and Client
