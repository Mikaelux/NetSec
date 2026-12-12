- The attack replays message 3 in order to reset the PN, the client frames thus reuse the same keystreams as before. This means that replaying the frame gives us a cipher encrypted the same way. We can thus use C1 ⊕ C2 = P1 ⊕ P2, knowing one of the plaintexts can lead us to knowing the other through xor: P1 =  C1 ⊕ C2 ⊕ P2

- We start by identifying the frames concerned, i.e: C1 and C2. Since we know C2 is supposed to be a replay of a message 3, we look for a pair of message 3 frames where the second doesn't come with a message 1 and 2 since it's a replayed frame.
![Filtering by eapol](screenshots/L2_eapol_filter.png)

- We filter by EAPoL *(tshark -r capture.pcap -Y "eapol" -T fields \
  -e frame.number -e frame.time_relative -e wlan.sa -e wlan.da \
  -e eapol.keydes.replay_counter -e wlan.fc.retry)* (Extensible Authentication Protocol over LAN) to isolate the 4 way handshake frames, we also add a column through preferences>columns>add column for the message number
![Relevant frames](screenshots/L2_eapol_highlight.png)

- The two frames selected are sent to the same supplicant, with the second set of 3->4 messages missing their initial 1->2, hinting that they could possibly be the attacker's replay.
- We can verify this hypothesis by checking the PN in comparison to the frame numbers for the Apple supplicant device (Apple_06:57:69), keeping in mind that frame number 270 is the frame we're assuming to be the message 3 replay.

![PN replay](screenshots/L2_PN_recount.png)

- We filter by the apple device's MAC address as the transmitter, and notice the cutoff with frame 271 (message 4) where the PN added as a column resets from 0x0D back to 0x01. Now we need to identify the two encrypted messages we can use, as previously stated, the keystream is reused when the PN is reused. 
![Filtering by apple device, sorted by PNs](screenshots/L2_phone_filter.png)

- Duplicate PNs aren't necessarily useful, we're looking for a pair with the same PN but that center the message 3 replay frame number between theirs. A trim condition is also the provided plaintext for C1 ***expense-form.txt*** which alone is 1.3kb, so our first message's frame length needs to be <u>AT LEAST</u> 1300
![Most likely frames](screenshots/L2_highlighted_target_messages.png)

- The initial frame observed here is the only one relatively close to the size, as stated in the challenge technique:
>An encrypted frame body is: CCMP header (8 bytes, holding the PN), then the encrypted LLC/SNAP header (8), IPv4 (20) and TCP (20) headers, the TCP payload, and an 8-byte MIC.

the ***expense-form.txt*** file is 1367 bytes, when summed with the rest we get approximatively ~1431 (compared to frame 192 with frame length 1436) which matches up almost perfectly, unlike all other frames (all < 203).

- We take the two frames: 192 and 375 and fetch their data body through the following tshark commands:
![Frame number 192's data](screenshots/L2_tsharkdata1.png)
![Frame number 375's data](screenshots/L2_tsharkdata2.png)

- We used a simple script that trims the payloads to remove the headers (48 bits of the encrypted LLC SNAP, IPV4 and TCP headers (The CCMP isnt in the data body, so we dont include it in the trimmed bits)) and XORs the plaintext from expense-form.txt with C1 (frame 192 data) and C2 (frame 375 data) then prints the frame 375 decrypted data:

*** 
b'POST /login HTTP/1.1\r\nHost: intranet.acme.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 64\r\n\r\nuser=l.ferrari&password=netsec{a779a3139f7fe28c936bac6f2ebf78c1}'
POST /login HTTP/1.1
Host: intranet.acme.test
Content-Type: application/x-www-form-urlencoded
Content-Length: 64

user=l.ferrari&password=netsec{a779a3139f7fe28c936bac6f2ebf78c1}
***

The password/flag are thus: netsec{a779a3139f7fe28c936bac6f2ebf78c1}









