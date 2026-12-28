"use strict";
// Rules for a Wireshark packet list saved as CSV.
if (typeof module !== "undefined") Object.assign(globalThis, require("./csv.js"));

const PACKET_FIELDS = {
  time: ["Time", "frame.time_relative", "Timestamp"],
  source: ["Source", "Source IP", "Source Address", "Src", "ip.src"],
  destination: ["Destination", "Destination IP", "Destination Address", "Dst", "Dest", "ip.dst"],
  protocol: ["Protocol", "Proto", "_ws.col.Protocol"],
  length: ["Length", "Len", "frame.len", "Packet Length"],
  info: ["Info", "Information", "_ws.col.Info"],
};
const NETWORK_DEFAULTS = { packets: 50, hosts: 10, ports: 10, icmp: 30, dns: 30, pair: 40, syn: 20 };

function readPackets(text) {
  const { rows, missing } = readTable(text, PACKET_FIELDS, { source: "a Source address", destination: "a Destination address" });
  for (const p of rows) {
    p.protocol = p.protocol.toUpperCase();
    // Wireshark writes "51532 → 443 [SYN] Seq=0". Older versions use > instead of the arrow.
    const ports = /(?:^|\s)(\d{1,5})\s*(?:→|>|->)\s*(\d{1,5})(?=\s|$)/.exec(p.info);
    p.from = ports ? Number(ports[1]) : null;
    p.to = ports ? Number(ports[2]) : null;
    p.syn = /\[SYN\]/.test(p.info); // a new connection. [SYN, ACK] is the answer to one.
  }
  return { packets: rows.filter((p) => p.source && p.destination), missing };
}

const isGroup = (address) => /^(?:22[4-9]|23\d)\.|\.255$|^255\.|^ff|^broadcast$|^(?:01:00:5e|33:33)/i.test(address);
const isDns = (p) => p.protocol === "DNS";
const isIcmp = (p) => p.protocol.startsWith("ICMP");

function analyzePackets(packets, limit) {
  const findings = [];
  const add = (points, severity, name, source, destination, seen, threshold, words) => findings.push({
    points, severity, name, source, destination, ...words,
    facts: [["Source", source], ["Destination", destination], ["Observed", seen], ["Your threshold", `more than ${threshold}`]],
  });
  const bySource = new Map();
  for (const p of packets) bySource.has(p.source) ? bySource.get(p.source).push(p) : bySource.set(p.source, [p]);

  for (const [source, sent] of bySource) {
    if (sent.length > limit.packets) add(10, "Low", "High packet volume", source, "", `${sent.length} packets`, limit.packets, {
      why: "This computer sent more than you expected. That deserves a look, but volume alone says nothing about intent.",
      benign: "A file transfer, updates, a backup, a video call or a busy server.",
      next: ["Find out which device this is.", "See which destinations and protocols make up most of it.", "Ask whether this is normal for the device at this time."],
    });

    const hosts = new Set(sent.filter((p) => !isGroup(p.destination)).map((p) => p.destination));
    if (hosts.size > limit.hosts) add(20, "Medium", "Possible host scanning", source, "", `${hosts.size} different destinations`, limit.hosts, {
      why: "One computer contacting many others in a short capture can mean someone is mapping the network.",
      benign: "Monitoring, asset discovery or vulnerability scanning tools. A web browser also contacts many internet hosts.",
      next: ["Check whether the device is an approved scanner.", "See if the destinations follow each other in order, such as .1, .2, .3.", "Look at which ports it tried and whether anyone answered."],
    });

    for (const [destination, ports] of portsTried(sent)) {
      if (ports.size > limit.ports) add(25, "Medium", "Possible port scanning", source, destination, `${ports.size} different ports, such as ${[...ports].sort((a, b) => a - b).slice(0, 8).join(", ")}`, limit.ports, {
        why: "Trying many ports on one computer is how scanners find open services.",
        benign: "Approved security testing, service discovery, or software that uses many ports.",
        next: ["Check whether the scan was approved.", "Look for replies marked [SYN, ACK]: those ports are open.", "Look for later traffic to any open port."],
      });
    }

    const icmp = sent.filter(isIcmp).length;
    if (icmp > limit.icmp) add(15, "Low", "High ICMP activity", source, "", `${icmp} ICMP packets`, limit.icmp, {
      why: "ICMP is what ping uses. A lot of it can be a search for live computers, or a flood.",
      benign: "Someone troubleshooting, or a tool that checks whether systems are up.",
      next: ["Count the destinations: many means a sweep, one means a long ping or a flood.", "Check how fast they were sent.", "Ask whether anyone was testing the network."],
    });

    const dns = sent.filter(isDns).length;
    if (dns > limit.dns) add(10, "Low", "High DNS activity", source, "", `${dns} DNS packets`, limit.dns, {
      why: "Malware may look up names again and again to find its controller, or hide data inside the lookups.",
      benign: "Normal browsing, updates, a wrong setting that keeps retrying, or this being the DNS server itself.",
      next: ["Read the names in the Info column.", "Look for long random names, or one name at steady intervals.", "Check which program makes the lookups."],
    });

    for (const [destination, count] of countBy(sent, (p) => p.destination)) {
      if (count > limit.pair) add(5, "Low", "Repeated communication", source, destination, `${count} packets, mostly ${countBy(sent.filter((p) => p.destination === destination), (p) => p.protocol)[0]?.[0] || "unknown protocol"}`, limit.pair, {
        why: "Steady contact with one destination can be automated.",
        benign: "Ordinary app traffic, a download, streaming or a backup.",
        next: ["Find out who owns the destination.", "Check whether the timing is regular, like a heartbeat.", "Check which program is talking."],
      });
    }

    const syn = sent.filter((p) => p.syn).length;
    if (syn > limit.syn) add(15, "Medium", "Many new connection attempts", source, "", `${syn} packets marked [SYN]`, limit.syn, {
      why: "Each one asks to start a connection. Many of them can come from scanning, or from a flood.",
      benign: "A page with many parts, or a program retrying a service that is down.",
      next: ["Compare them with [SYN, ACK] replies.", "Check whether they go to many ports, many computers or one service.", "Look at the timing."],
    });
  }
  const order = { High: 0, Medium: 1, Low: 2 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || b.points - a.points);
  // Each rule counts once, so a big file does not score high only because it is big.
  const score = [...new Map(findings.map((f) => [f.name, f.points]))];
  const total = score.reduce((sum, [, points]) => sum + points, 0);
  return { findings, score, total, label: total >= 50 ? "High activity" : total >= 20 ? "Elevated activity" : "Quiet" };
}

// TCP: only packets that open a connection. UDP: only packets towards the lower port. Replies would look like scans.
function portsTried(sent) {
  const tried = new Map();
  for (const p of sent) {
    if (p.to === null || !(p.syn || (p.protocol === "UDP" && p.from > p.to))) continue;
    if (!tried.has(p.destination)) tried.set(p.destination, new Set());
    tried.get(p.destination).add(p.to);
  }
  return tried;
}

if (typeof module !== "undefined") module.exports = { readPackets, analyzePackets, NETWORK_DEFAULTS };
