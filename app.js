"use strict";
let state = null;

connectFiles(SAMPLES, NETWORK_DEFAULTS, (text, settings, name) => {
  const { packets, missing } = readPackets(text);
  if (!packets.length) throw new Error("No packets with both a source and a destination were found.");
  state = { packets, ...analyzePackets(packets, settings) };
  const sources = countBy(packets, (p) => p.source), targets = countBy(packets, (p) => p.destination), protocols = countBy(packets, (p) => p.protocol);
  const lengths = packets.map((p) => Number(p.length)).filter((n) => n > 0);
  fill("overview", cards([
    ["Packets", packets.length.toLocaleString("en")], ["Source hosts", sources.length], ["Destination hosts", targets.length],
    ["Most active source", sources[0][0]], ["Most contacted", targets[0][0]], ["Most common protocol", protocols[0]?.[0] || "unknown"],
    ["Average packet size", lengths.length ? `${Math.round(lengths.reduce((a, b) => a + b, 0) / lengths.length)} bytes` : "unknown"]]));
  $("level").textContent = state.label;
  $("level").style.color = `var(--${state.total >= 50 ? "high" : state.total >= 20 ? "medium" : "low"})`;
  fill("receipt", receipt("Investigation score", state.score, String(state.total), "Each rule counts once. The points set an order to work in. They are not a chance of attack."));
  fill("charts", bars("Top 10 sources", sources.slice(0, 10), " packets"), bars("Top 10 destinations", targets.slice(0, 10), " packets"), bars("Protocols", protocols.slice(0, 12), " packets"));
  options("f-source", sources.map(([k]) => k)); options("f-dest", targets.map(([k]) => k)); options("f-proto", protocols.map(([k]) => k)); options("f-sev", ["High", "Medium", "Low"]);
  filter();
  const lost = missing.length ? ` Not in this file: ${missing.join(", ")}. Rules that need them were skipped.` : "";
  return `${name}: ${packets.length.toLocaleString("en")} packets loaded.${lost}`;
});

function filter() {
  if (!state) return;
  const [source, dest, proto, sev, text] = ["f-source", "f-dest", "f-proto", "f-sev", "f-text"].map((id) => $(id).value);
  const has = (...values) => values.join(" ").toLowerCase().includes(text.toLowerCase());
  const packets = state.packets.filter((p) => (!source || p.source === source) && (!dest || p.destination === dest) && (!proto || p.protocol === proto) && has(p.source, p.destination, p.protocol, p.info));
  const busy = new Set(packets.map((p) => p.source)); // so the packet filters also narrow the findings
  const findings = state.findings.filter((f) => busy.has(f.source) && (!dest || !f.destination || f.destination === dest) && (!sev || f.severity === sev));
  fill("findings", ...(findings.length ? findings.map(findingCard) : [el("p", { text: state.findings.length ? "No findings match these filters." : "Nothing passed your thresholds. That is normal for everyday traffic." })]));
  fill("packets-table", table("Packets", [["Time", (p) => p.time], ["Source", (p) => p.source], ["Destination", (p) => p.destination], ["Protocol", (p) => p.protocol], ["Length", (p) => p.length], ["Info", (p) => p.info.slice(0, 300), true]], packets));
}
for (const id of ["f-source", "f-dest", "f-proto", "f-sev", "f-text"]) $(id).addEventListener("input", filter);
