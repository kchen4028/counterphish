"use strict";
// Everything that comes from an email is written with textContent, never innerHTML.
const $ = id => document.getElementById(id);
const results = [];
const VERDICTS = { likely_phishing: "Likely phishing", suspicious: "Suspicious", no_strong_signs: "No strong signs" };

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
const flagged = r => r.verdict === "suspicious" || r.verdict === "likely_phishing";
const pct = (n, d) => d ? (100 * n / d).toFixed(1) + "%" : "–";

async function checkFile(file, label, trust) {
  const response = await fetch("/check/eml?trust_top_auth=" + trust, {
    method: "POST", body: file,
    headers: { "X-API-Key": $("key").value, "Content-Type": "application/octet-stream" },
  });
  if (!response.ok) {
    const error = new Error(response.status === 401 ? "Wrong or missing API key" : "Server returned " + response.status);
    error.status = response.status;
    throw error;
  }
  return { ...(await response.json()), file: file.name, label };
}

async function checkAll(files) {
  const label = $("label").value, trust = $("trust").checked;
  const failed = [];
  for (let i = 0; i < files.length; i++) {
    $("status").textContent = `Checking ${i + 1} of ${files.length}…`;
    try {
      const result = await checkFile(files[i], label, trust);
      results.push(result);
      addRow(result);
      summarise();
    } catch (error) {
      failed.push(`${files[i].name}: ${error.message}`);
      if (error.status === 401) break;
    }
  }
  $("status").textContent = failed.length
    ? `${failed.length} not checked. ${failed.slice(0, 3).join("; ")}`
    : `Checked ${files.length} file(s).`;
}

function addRow(r) {
  const tr = el("tr");
  if (r.label && flagged(r) !== (r.label === "phishing")) tr.className = "wrong";
  const name = el("td", r.file);
  name.append(el("div", `${r.sender}`, "sub"), el("div", r.subject, "sub"));
  const why = el("td"), list = el("ul");
  r.reasons.forEach(reason => list.append(el("li", reason)));
  why.append(r.reasons.length ? list : el("span", "Nothing found", "muted"));
  tr.append(name, el("td", { phishing: "Phishing", legit: "Legitimate" }[r.label] || "–"),
            el("td", VERDICTS[r.verdict], r.verdict), el("td", r.score),
            el("td", r.category.category.replaceAll("_", " ")), why);
  $("rows").append(tr);
  $("results").hidden = false;
}

function summarise() {
  const phish = results.filter(r => r.label === "phishing"), legit = results.filter(r => r.label === "legit");
  const caught = phish.filter(flagged).length, wrong = legit.filter(flagged).length;
  const total = phish.length + legit.length;
  $("accuracy").hidden = !total;
  $("detect").textContent = pct(caught, phish.length);
  $("detect-n").textContent = `phishing caught (${caught} of ${phish.length})`;
  $("fpr").textContent = pct(wrong, legit.length);
  $("fpr-n").textContent = `legitimate wrongly flagged (${wrong} of ${legit.length})`;
  $("acc").textContent = pct(caught + legit.length - wrong, total);
  $("acc-n").textContent = `overall correct (${total} labelled)`;
}

function downloadCsv() {
  // A leading = + - @ would be run as a formula by spreadsheet programs, so defuse it.
  const cell = v => `"${String(v).replace(/^[=+\-@\t\r]/, "'$&").replaceAll('"', '""')}"`;
  const rows = [["file", "label", "verdict", "score", "category", "sender", "subject", "reasons"],
    ...results.map(r => [r.file, r.label, r.verdict, r.score, r.category.category, r.sender, r.subject, r.reasons.join("; ")])];
  const link = el("a");
  link.href = URL.createObjectURL(new Blob([rows.map(row => row.map(cell).join(",")).join("\n")], { type: "text/csv" }));
  link.download = "counterphish-results.csv";
  link.click();
  URL.revokeObjectURL(link.href);
}

$("files").addEventListener("change", e => { checkAll([...e.target.files]); e.target.value = ""; });
for (const type of ["dragover", "dragleave", "drop"])
  $("drop").addEventListener(type, e => {
    e.preventDefault();
    $("drop").classList.toggle("over", type === "dragover");
    if (type === "drop") checkAll([...e.dataTransfer.files]);
  });
$("clear").addEventListener("click", () => {
  results.length = 0; $("rows").replaceChildren(); $("results").hidden = true; summarise(); $("status").textContent = "";
});
$("csv").addEventListener("click", downloadCsv);

fetch("/benchmark").then(r => r.json()).then(b => {
  b.runs.forEach(run => {
    const tr = el("tr");
    tr.append(el("td", run.name),
      el("td", `${pct(run.phishing_flagged, run.phishing_total)} (${run.phishing_flagged} of ${run.phishing_total})`),
      el("td", `${pct(run.legit_flagged, run.legit_total)} (${run.legit_flagged} of ${run.legit_total})`));
    $("bench").append(tr);
  });
  b.notes.forEach(note => $("notes").append(el("li", note)));
});
