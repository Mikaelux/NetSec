- The [code](chal1_code.py) fully fetches the flag from the capture file, this writeup only explains the logic behind the method+choices.

### The method
- The technique chosen from the offered ones is tcp timestamps
> TCP timestamps. The TSval option counts clock ticks since boot, at a rate hz that depends on the host. Plot TSval against time: every PC lies on its own line. Find the anchor's line and the connections on it. 
- The TSVal is a 4-byte value in the TCP timestamps option, it holds the sender's current timestamp clock value. It's linked to the sender device as the TSVal option counts clock ticks since boot (this method is outdated by RFC 7323). $$
\text{TSval}(t) \approx hz \cdot t + \text{offset}
$$

- TSVal alone as a value isn't enough because it combines the offset which is the clock's value at the beginning of the capture (the device-dependent part) and the product of frequency and time, which is the ticks accumulated since then. A device with a different offset and frequency can momentarily produce the same TSVal, which is why we need to isolate the offset.

### The token
- Our **anchor packet** is the mentioned POST to /admin/login 
> Someone logged in to the admin panel: the capture contains a single POST /admin/login. Find every other connection made by the same PC.
- We find the packet, its timestamp values (time, tsval) are our anchor line.
- The frequency is calculated using the anchor point and a reference frame's delta (delta time/delta tsval), while the reference is obtained by using the tcp stream (which can contain multiple devices because we're on NAT), testing over multiple values gives us the same result (1000Hz), so we use it for now.
- We attribute per TCP stream, taking the first packet of each stream (usually the SYN) and computing the offset for the stream. Only streams laying within the anchor's tolerance are kept, we can get false positives (as explained earlier) but no false negatives as they only depend on our TOLERANCE value.
- We then extract the X-traces of remaining packets, dupes are merged, and we organize them based on X (X-YYYYYY). We keep track of conflicts--which imply a different device's X-trace was included, but after execution there was none (so no need to deal wiht it)

- The flag is netsec{1ff7eed909a9bc3e0afccc38876717046dd82e0b06444138}

