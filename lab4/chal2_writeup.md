## Elaborating on Lock DOcumentation:
![Frame exchange](screenshots/L2_dev.png)
- The diagram describes the vendor's documentation on the locking and unlokcing process, each frame is encrypted with a key unique to each lock.
- Our job is to write a command frame able to unlock/lock the lock successfully, this requires:
  1. The counter to be consistent with what's previously observed in the provided capture.
  2. The decryption of the key used by the lock in order to figure out the other fields of the Command Frame.
- We are provided with:
  1. The challenge in plaintext, from listening over 9101/tcp
  2. The [capture file](chal2_capture.txt) for multiple locking and unlocking attempts, which we piped into a .txt file with only relevant fields, including the attribute handle, opcode, and value through the following tshark command `tshark -r '/home/arian/Downloads/capture-8(11).pcap' -Y btatt -T fields -e frame.number -e frame.time_relative -e btatt.opcode -e btatt.handle -e btatt.value > chal2_capture.txt`.

## Decrypting the messages:
- The figure is a sample of a capture as they are structured in the [.txt capture file](chal2_capture.txt).
![Capture Example](screenshots/L2_capture_example.png)
- The first observed value is the 6d01 corresponding to the bluetooth attribute opcode 0b, the Read Response function. Which is returning the counter to the read request sent by the app. Through observing subsequent exchanges, we notice this value incrementing by 0100 further cementing it as the counter.
- Next, a write request (12) writes 0100, telling the sensor to start pushing notifications.
- 1b is the Attribute handle value notification, i.e: A notification coming from the lock which corresponds to the documentation where the lock noitifies the random challenge, the value here: dc44bc02 is the challenge for this round.
- 12 is another write request, this time, writing the full 11 byte command frame: 865ddd5586aa7b81f3b78a
- 1b is the final notification, the success frame: 845ddd5586aa7ba8e2281d

- A XOR is the good initial guess, We can do the initial first-pass hypothesis test. $A \oplus B \oplus B = A$ such that A is the command frame and B is the status frame is successful, so we can move forward with XOR as our main strategy to find a key such that plaintext ^ key = cyphertext.

- XOR-ing the command and success frames together confirms an initial statement, the counter and challenge are the same in the command and status frames, and that they're both encrypted with the same key.
![initial xor](screenshots/L2_XOR_1.png)

### The Counter:
- Since we know the plaintext value of the counter and its cyphertext, we can use it to both get the key, and further confirm plaintext ^ key = cyphertext as the 'encryption' method.

- The first byte is dedicated to the opcode, so we test the following two bytes (respecting the sequence stated by the prompt). The counter is incremented on the app's side after being read to match what the lcok expects next, so we xor 86**5ddd**5586aa7b81f3b78a and 6e01 (6d01 incremented).

- This gives us 33dc, which we can test by decrypting the following command frame to see if we will get the following number 6f01. The next command frame in the [capture file](chal2_capture.txt) is 855cddbe7be0cf19ccfb0a so 
![XOR test](screenshots/L2_XOR_2.png)

- Iterating this over the command frames not only confirms we're going in the right direction but also gives us the second part of the key such that XX33DCXXXXXXXXXXXXXXXX.

### The opcode:
- We know that the bytes in the status frame corresponding to the same placement as the opcode are always 00 for a success, implying the opcode is one byte long. If we know the plaintext, and cyphertext, we are able to XOR the key. 84 ^ 00 = 84. So we can keep that as the first byte of the key.

- The key is now 8433DCXXXXXXXXXXXXXXXX.

### The challenge: 
- The challenge is as easy as the counter since we already know the plaintext for each command/success frame from the challenge notification, so we just xor the two together (with a 3 byte offset for the command frame), and test the key over a different command frame to check against the challenge.

- Key XOR:
![Key](screenshots/L2_XOR_3.png)
- Test+Challenge:
![Test](screenshots/L2_XOR_TEST.png)

- The key is now 8433dc89c21679XXXXXX

### The CRC-32:
- The point of a CRC is to catch accidental data corruption in network transmissions, we can only assume that the crc-32 is applied to the plaintext of the previous data (opcode-counter-challenge) then encoded.

- We can test out this assumption by generating the crc, xor-ing the key, then testing it over all the other iterations => A consistent response means that the assumption is correct.

- A [script](crc_algo.py) calculates the crc for the initial values' plaintext, which we can then XOR against the last 4 bytes of the command to get a potential.

- Hypothesized key: e9d9b532
![key](screenshots/L2_XOR_4.png)

- We test against **8540dd4fd84b7e3a7a9e6a**, the counter is 7201 and the challenge is c61a5d07 => the plaintext is 017301c61a5d07, we run it through the script and get d3a32b58 as the plaintext crc32. If it matches the last 4 bytes of the command frame 3a7a9e6a:
![last test](screenshots/L2_XOR_5.png)

- The complete key is thus: 8433dc89c21679E9D9B532


## The code
- We use this key to encrypt the frame we make, which is composed of the 01 opcode, the last counter in the capture file (7301) incremented, the challenge which we will get through the 9101/tcp, and the crc.
- This is sent in the same format as the previous command handles, with the opcode 0x12 and attributes as 0x0025.


