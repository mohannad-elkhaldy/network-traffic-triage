# Test on a real port scan

28 December 2026. This was a real capture from my own lab, not made-up data.

## What was done

1. Scanned my own Kali Linux virtual machine with nmap, from the same machine.
2. Recorded the traffic in Wireshark.
3. Exported the packet list as CSV and loaded it into the tool.

## What the tool said

| | |
| --- | --- |
| Packets | 2,001 |
| Verdict | High activity |
| Score | 55 |

| Finding | Observed | Points |
| --- | --- | --- |
| Possible port scanning | 1,000 different ports | +25 |
| Many new connection attempts | 1,000 SYN packets | +15 |
| High packet volume | 2,001 packets | +10 |
| Repeated communication | | +5 |

## Following it up

The tool suggests looking for `[SYN, ACK]` replies, because those ports are open. In Wireshark, the filter `tcp.flags==18` showed exactly one reply, from port 3306. That port is normally used by MySQL or MariaDB. Which program was answering was not checked.

## What this does not show

- It is one scan, inside one machine, with very little other traffic. A slow scan hidden in a busy network would be harder to spot.
- All four findings come from the same scan. They are not four separate problems.

The capture is not included. The test was done with the help of an AI assistant.
