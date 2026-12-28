"use strict";
// Run with Node 20 or newer:  node --test tests/tools.test.js
const test = require("node:test"), assert = require("node:assert"), fs = require("fs"), path = require("path");
const { readTable, splitCsv } = require("../csv.js");
const net = require("../engine.js"), NET = require("../samples.js").SAMPLES;
const packets = (text, change = {}) => net.analyzePackets(net.readPackets(text).packets, { ...net.NETWORK_DEFAULTS, ...change });
const names = (report) => report.findings.map((f) => f.name);

test("CSV: quotes, line breaks, separators, odd column names and broken files", () => {
  assert.deepEqual(splitCsv('a,"b ""x"", y\nz"\r\n1,2', ","), [["a", 'b "x", y\nz'], ["1", "2"]]);
  for (const text of ["Event ID;User\n1;a", "\uFEFFevent_id,user\n1,a", "EventID\tUser\n1\ta"]) {
    assert.deepEqual(readTable(text, { id: ["Event ID"], user: ["User"] }, { id: "an id" }).rows, [{ id: "1", user: "a" }]);
  }
  for (const bad of ["", "   \n", 'id\n"a,b', "id\n", "PK\0\0", "other\n1"]) assert.throws(() => readTable(bad, { id: ["id"] }, { id: "an id" }), Error);
});

test("Network: demo sequence", () => {
  assert.deepEqual(names(packets(NET["normal traffic"])), []);
  assert.ok(names(packets(NET["high volume"])).includes("High packet volume"));
  assert.ok(names(packets(NET["network scan"])).includes("Possible host scanning"));
  assert.ok(names(packets(NET["network scan"])).includes("Possible port scanning"));
  for (const name of ["High packet volume", "Possible host scanning", "High ICMP activity", "High DNS activity", "Repeated communication"]) assert.ok(names(packets(NET["mixed SOC lab"])).includes(name), name);
});

test("Network: a threshold means more than, and server replies are not a port scan", () => {
  const rows = (n, line) => `Source,Destination,Protocol,Info\n${Array.from({ length: n }, (_, i) => line(i)).join("\n")}`;
  const same = (n) => names(packets(rows(n, () => "10.0.0.1,10.0.0.2,TCP,x")));
  assert.ok(!same(50).includes("High packet volume") && same(51).includes("High packet volume"));
  assert.ok(!names(packets(rows(30, (i) => `10.0.0.5,10.0.0.1,TCP,443 → ${50000 + i} [SYN; ACK] Seq=0`))).includes("Possible port scanning"));
});

test("Page: no outside files, no HTML from data, nothing sent", () => {
  const read = (f) => fs.readFileSync(path.join(__dirname, "..", f), "utf8");
  assert.match(read("index.html"), /default-src 'none'/);
  assert.doesNotMatch(read("index.html"), /(?:src=|<link[^>]*href=)"(?:https?:)?\/\//);
  for (const f of ["app.js", "engine.js", "ui.js", "csv.js"]) {
    assert.doesNotMatch(read(f), /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|\bfetch\(|XMLHttpRequest|sendBeacon|WebSocket|localStorage/, f);
  }
});
