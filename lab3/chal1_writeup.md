- The challenge consists of recovering a passphrase to decrypt the traffic on the Acme-WiFi network. Acme-WiFi uses WPA2-PSK which is a WiFi security mode that uses a single shared passphrase to authenticate traffic and AES encryption to protect it. both the client and AP derive a Pairewise Master Key (PM)K from the passphrase using the following formula:
$$\text{PMK} = \text{PBKDF2-HMAC-SHA1}(\text{passphrase},\ \text{ESSID},\ 4096,\ 256\text{ bits})$$.
A pairwise Transient Key (PTK) is then derived using two Nonces exchanged between the AP and Client along with their MAC addresses, the Key Confirmation Key part of the PTK is used to compute the 128-bit (16-byte) Message Integrity Code (MIC).

- With access to the EAPOL handshake messages we have access to the unencrypted MIC, the nonces, the ESSID and the MAC addresses of the AP and Client. This lets us execute an offline guessing attack, where we test possible passphrases, rederive the keys ourselves, and compare the obtained MICs. since the MIC uses HMAC-SHA1 the same passphrase should generate the same MIC.

### Steps:

- We start by identifying the packets concerned, the information needed is contained in the 4-way handshake, so we need a successfully completed handshake's packets for the "Acme-WiFi"

![Finding the bssid](screenshots/L1_identifying_bssid.png)

- The SSID is a human-readable field, in order to be able to select packets related to the target WiFi, we can get the bssid either through inspecting the frame details, or by adding the bssid (wlan.bssid) as its own column. The bssid is 00:1a:1e:aa:df:df.

- The WPA2 4-way handshake runs over EAPOL, so we filter for EAPOL and the bssid found earlier:
![Filtering for handshake packets](screenshots/L1_message_sequences.png)
the selected packets can be exported as a singular pcap. We can choose either device as our targeted frames since both show healthy activity after message 4 and no duplicate EAPOL frames.
The selection needs to contain the beacon frame as well as all 4 messages.
![Exported frames](screenshots/L1_hxcap_extract.png)

- The exported frames are passed to the hcxpcapngtool from the hcxtools suite for Wi-fi security auditing, this particular tool converts Wi-Fi capture files into a hash format ready for password auditing.
![Using hcxpcapngtool](screenshots/L1_hexcap_command.png)

- The output file (-o L1_hashcat.hc22000) is then passed to the hashcat tool to attempt a guessing attack:

![Hashcat executed command](screenshots/L1_hashcatcmd.png)

*Attack is ran using --potfile-disable because this was the second run of the command to get the screenshot, and hashcat keeps cracked hashes in potfiles*

- We run the hashcat command with the 22000 hash mode dedicated to WPA-PBKDF2-PMKID+EAPOL, on attack mode 3 for brute-force. Iterating over the passphrase space is computatioanlly expensive, the prompt defines a password pattern defined by the Acme IT policy that we can use to narrow the search down to just a 6 digit pattern:
>Acme's IT policy says the Wi-Fi passphrase is always Acme followed by six digits.

- We can define this constraint as a mask using the built-in charsets in hashcat, 'Acme?d?d?d?d?d?d' with *?d* the charset defining digits [0-9]. Put together it gives us `hashcat -m 22000 L1_hashcat.hc22000 -a 3 'Acme?d?d?d?d?d?d' `

![Discovered Passphrase](screenshots/L1_hashcat_res.png)

- The result obtained is 'Acme898136', we can now use this passphrase to decrypt the traffic through the Edit>Preferences panel or by using the shortcut `Ctrl+Shift+P`, then protocol>IEEE 802.11>Decryption Keys :

![Decryption Option](screenshots/L1_decryption_option.png)

![Decryption menu](screenshots/L1_decryption_setup.png)

- The decryption keys menu allows us to enable decryption keys by ticking the boxand define a key by choosing the type and the key as 'MyPassword:MySSID' in our case Acme898136:Acme-WiFi.

- The decrypted traffic is highlighted in green in wireshark, from the protocol hierarchy, we can proceed with filtering for http packets only to group the decrypted packets the client could've used to send the flag to the intranet.
![HTTP is the only application layer protocol](screenshots/L1_protocol_hierarchy.png)

- We can filter for only http packets using 'http' or _ws.col.protocol == "HTTP", and specify the POST method since the employee is the one sending the FLAG:
![The flag is in the data: text/plain field](screenshots/L1_found_flag.png)

- We can find the flag in the packet details in the Line-based text data field: netsec{e9ba37fb48a7eaa6e850bfdb7d40e2dc}



















