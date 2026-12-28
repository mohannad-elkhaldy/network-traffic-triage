# Network Traffic Triage Tool

Load a Wireshark packet list and see which computers deserve a closer look, and why.

## Try it

**Live page:** https://slumpy-grumpy.github.io/network-traffic-triage/

Or download this repository and double-click `index.html`. There is nothing to install, and buttons load made-up data.

## Privacy

All the work happens in your browser. The page also tells the browser to block every outside connection, so it could not send your data even by mistake. Nothing is saved when you close it.

## Use your own capture

1. In Wireshark, capture traffic and stop.
2. Choose File, Export Packet Dissections, As CSV.
3. Open that file in the tool.

Only capture traffic on networks you own or may monitor.

## The rules

| Finding | Default |
| --- | --- |
| High packet volume | more than 50 packets from one source |
| Possible host scanning | more than 10 destinations from one source |
| Possible port scanning | more than 10 ports tried on one destination |
| High ICMP activity | more than 30 packets |
| High DNS activity | more than 30 packets |
| Repeated communication | more than 40 packets to one destination |
| Many new connection attempts | more than 20 packets marked `[SYN]` |

You can change every number. They are for learning: a busy server passes them every minute. Each finding also gives a harmless explanation and next steps.

Replies from a server go to many ports on the client, which looks like a scan. So the port rule only counts packets that open a connection.

## Tested on a real scan

A real nmap scan of my own lab machine was recorded in Wireshark and loaded into the tool. It flagged the scan: 1,000 ports tried, score 55. [See the result](results/README.md).

## Samples

`samples/` holds four made-up captures: normal traffic, high volume, a network scan, and a mix.

## Limits

- A finding is a reason to look, never proof of an attack.
- A CSV holds less than the full capture, and encryption hides content.
- Behind a router, many devices can share one address.
- It does not replace Wireshark, an IDS or a SIEM.

## Ideas for later

Raw `.pcapng` files, time windows, and a report to download.

## Tests

`node --test tests/tools.test.js` with Node 20 or newer. The tests cover the demos, broken files and the privacy settings.

Built as a learning project with an AI coding assistant. The idea comes from [a video by The Social Dork](https://www.youtube.com/watch?v=nuYT-fZgAVk).
