- phone_filter image : mention that we sort by PN to check for double PNs 
- after highlighted_target_messages : point out how the message 3 No. is between message 1 and 2 
- We pick the message to attempt by identifying a length that looks like it matches the file size (expense-form.txt is 1367 bytes)
- 

- The attack replays message 3 in order to reset the PN, the client frames thus reuse the same keystreams as before. This means that replaying the frame gives us a cipher encrypted the same way. We can thus use C1 ⊕ C2 = P1 ⊕ P2, knowing one of the plaintexts can lead us to knowing the other through xor: P1 =  C1 ⊕ C2 ⊕ P2

- We start by identifying the frames concerned, i.e: C1 and C2. Since we know C2 is supposed to be a replay of a message 3, we look for a pair of message 3 frames where the second doesn't come with a message 1 and 2 since it's a replayed frame.

![Filtering by eapol](screenshots/L2_eapol_filter.png)





