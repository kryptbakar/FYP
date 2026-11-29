// The labelling tool's core (validation, CSV export/import, per-labeller order), run from
// the template itself, so the page and this test cannot drift apart.
//   node eval/tests/labelling_tool.test.js
const fs = require("fs"), path = require("path"), assert = require("assert");
const src = fs.readFileSync(path.join(__dirname, "..", "labelling", "template.html"), "utf8");
const core = src.split("/*CORE-START*/")[1].split("/*CORE-END*/")[0];
const T = new Function(core + "; return { problems, toCSV, parseCSV, fromRow, seededOrder, HEADER, SIGNALS };")();

const good = { disposition: "MONITOR", severity: "HIGH", signals: ["reachability", "intrinsic_severity"],
               rationale: "Real but not reachable from outside, so it can wait.", gaps: "",
               confidence: "probable", labelled_at: "2026-11-29T10:00:00Z" };

// complete vs invalid labels (rubric §2, §7, §12)
assert.deepStrictEqual(T.problems(good), []);
assert(T.problems({ ...good, disposition: "INSUFFICIENT_EVIDENCE" }).some(p => /evidence gaps/.test(p)),
       "INSUFFICIENT_EVIDENCE with empty evidence_gaps is invalid (§7)");
assert.deepStrictEqual(T.problems({ ...good, disposition: "INSUFFICIENT_EVIDENCE", gaps: "No asset record." }), []);
assert(T.problems({ ...good, rationale: "ok" }).length, "a rationale is required");
assert(T.problems({ ...good, signals: [] }).length, "deciding signals are required");
assert(T.problems({ ...good, disposition: "DISMISS", rationale: "Duplicate of the other finding." })
         .some(p => /twin/.test(p)), "a duplicate must name its twin (§6)");
assert.deepStrictEqual(T.problems({ ...good, disposition: "DISMISS", rationale: "Duplicate of case 3371." }), []);
assert(T.problems(undefined).length >= 4);

// export: exact header, incomplete labels become UNLABELLED rows (never half a label), quoting
const tricky = { ...good, rationale: 'Says "admin", then a comma, and\na new line.' };
const csv = T.toCSV(["1", "2", "3"], { "1": tricky, "2": { ...good, severity: "" } }, "rubric-v2");
const lines = csv.split("\r\n");
assert.strictEqual(lines[0], T.HEADER.join(","));
assert.strictEqual(T.HEADER.join(","), "case_id,disposition,severity,rationale,deciding_signals,evidence_gaps,confidence,rubric_version,labelled_at");
const back = T.parseCSV(csv);
assert.strictEqual(back.length, 3);
assert.strictEqual(back[0].rationale, tricky.rationale, "quotes, commas and newlines survive");
assert.strictEqual(back[0].deciding_signals, "reachability;intrinsic_severity");
assert.strictEqual(back[1].disposition, "", "an incomplete label is exported unlabelled");
assert.strictEqual(back[2].rubric_version, "rubric-v2");
assert.deepStrictEqual(T.fromRow(back[0]).signals, good.signals);

// order: a permutation, stable per labeller, different between labellers
const ids = Array.from({ length: 63 }, (_, i) => String(i + 1));
const a1 = T.seededOrder(ids, "stamp|primary|AB"), a2 = T.seededOrder(ids, "stamp|primary|AB");
const b = T.seededOrder(ids, "stamp|primary|CD");
assert.deepStrictEqual(a1, a2);
assert.deepStrictEqual(a1.slice().sort(), ids.slice().sort());
assert.notDeepStrictEqual(a1, b);

assert.deepStrictEqual(T.SIGNALS.map(s => s[0]), ["confirmed_malicious", "known_exploitation", "reachability",
  "asset_criticality", "corroboration", "intrinsic_severity"], "rubric §9 order and the slugs label files use");

fs.writeFileSync(process.argv[2] || "/dev/null", csv);
console.log("labelling tool core: all checks passed");
