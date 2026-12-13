- The challenge consists of regrouping the frames we identified to contain relevant data and regroup them.
- A [script](chal1_code.py) handles the grouping part, this .md will cover how and why we picked the filters that eliminate the noise.

## Writeup:
- We start by identifying the advertising address by filtering using the sensor's name in order to pinpoint the new access address.
![Advertising Address for sensor](screenshots/L1_blte_adv.png)
- New Access Addresses are set with the CONNECT_IND response, the PDU calue of which is 0x05, so we filter the packets with btle.advertising_header.pdu_type == 0x05, combining these filters gives us the only packet that sets a new access address between an end device and the targeted sensor:
![Packet concerné](screenshots/L1_unique_packet.png)
- The packet Details pane shows us the new access address (0xe95fa455) through Bluetooth Low Energy Link Layer>Link Layer Data>Access Address, which creates the dedicated channel for the specific link between the device and sensor and helps narrow down the noise into only the packets sent between them. This is the first part of our final filter
![New access address](screenshots/L1_new_accessaddr.png)
- The device pushes values with *Handle Value Notification*, corresponding to the btatt.opcode 0x1b which we filter by to regroup the values of the log. This si the second part of our filter
- The UUID provided in the prompt 6e400001-b5a3-f393-e0a9-e50e24dc4179 identifies the *Log Data* characteristic. Notifications don't carry the UUID, only the corresponding handle -- i.e: a reference to the *Log Data* characteristic's value entry in the service's attribute table.
![Attribute Table](screenshots/L1-handle.png)
- The handle matching the UUID is 0x0030. This is the third part of our filter.

### Final Regrouped Packets:

![The full filter](screenshots/L1_full_filter.png)
- The full filter is `btle.access_address == 0xe95fa455 && btatt.handle==0x0030 && btatt.opcode == 0x1b`, we can use this in a [script](chal1_code.py) that checks for missing and doubled packets in order to group them up and reorders them properly in order to find the flag.
![Flag](screenshots/L1_script_result.png)
- The flag obtained is netsec{4d57819b02e49911aa57900bb9acbd69}
