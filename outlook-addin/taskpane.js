"use strict";
// Reads the open message, sends it to the CounterPhish API (same server as this page) and shows the answer.
const $ = id => document.getElementById(id);
const VERDICTS = {
  likely_phishing: "Likely phishing. Don't click links, reply or open attachments.",
  suspicious: "Suspicious. Check with the sender another way before acting.",
  no_strong_signs: "No strong warning signs found. This does not prove the message is safe.",
};
// On a personal mail domain, "the sender mentions your organisation" makes no sense.
const PERSONAL_DOMAINS = ["outlook.com", "hotmail.com", "live.com", "gmail.com", "yahoo.com", "icloud.com"];
let run = 0;   // ignores answers for a message the user has already moved away from

const call = start => new Promise((resolve, reject) => start(result =>
  result.status === Office.AsyncResultStatus.Succeeded ? resolve(result.value) : reject(result.error)));

/** Split raw internet headers into [name, value] pairs, joining folded lines. */
function parseHeaders(raw) {
  return raw.replace(/\r?\n[ \t]+/g, " ").split(/\r?\n/).map(line => {
    const colon = line.indexOf(":");
    return colon > 0 ? [line.slice(0, colon).toLowerCase(), line.slice(colon + 1).trim()] : null;
  }).filter(Boolean);
}

async function readMessage(item) {
  const html = await call(done => item.body.getAsync(Office.CoercionType.Html, done));
  let headers = [];
  if (Office.context.requirements.isSetSupported("Mailbox", "1.8")) {
    headers = parseHeaders(await call(done => item.getAllInternetHeadersAsync(done)));
  }
  const all = name => headers.filter(h => h[0] === name).map(h => h[1]);
  const first = (name, max) => (all(name)[0] || "").slice(0, max);
  const me = Office.context.mailbox.userProfile.emailAddress || "";
  const domain = me.split("@")[1] || "";
  const name = (item.from?.displayName || "").replace(/["\\<>]/g, "");
  return {
    hasHeaders: headers.length > 0,
    body: {
      sender: `"${name}" <${item.from?.emailAddress || ""}>`.slice(0, 500),
      recipient: me,
      own_domain: PERSONAL_DOMAINS.includes(domain.toLowerCase()) ? "" : domain,
      reply_to: first("reply-to", 500),
      subject: (item.subject || "").slice(0, 1000),
      html: html.slice(0, 1000000),
      auth_results: all("authentication-results").slice(0, 10),
      list_unsubscribe: first("list-unsubscribe", 2000),
      list_id: first("list-id", 500),
      precedence: first("precedence", 50),
    },
  };
}

function show(result, hasHeaders) {
  $("verdict").textContent = VERDICTS[result.verdict];
  $("verdict").className = result.verdict;
  $("reasons").replaceChildren(...result.reasons.map(reason => {
    const li = document.createElement("li");
    li.textContent = reason;
    return li;
  }));
  $("meta").textContent = `Score ${result.score} · ${result.category.category.replaceAll("_", " ")} · ` +
    `${result.links_checked} link(s) checked` + (hasHeaders ? "" : " · headers not available in this Outlook version");
  $("result").hidden = false;
}

async function check() {
  const mine = ++run;
  const item = Office.context.mailbox.item;
  $("result").hidden = true;
  $("again").hidden = true;
  const key = localStorage.getItem("counterphishKey") || "";
  if (!item) { $("status").textContent = "Select an email to check it."; return; }
  if (!key) { $("status").textContent = "Enter your API key under Settings."; $("settings").open = true; return; }
  $("status").textContent = "Checking…";
  try {
    const message = await readMessage(item);
    const response = await fetch("/check", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": key },
      body: JSON.stringify(message.body),
    });
    if (mine !== run) return;
    if (!response.ok) throw new Error(response.status === 401 ? "the API key was rejected" : `server returned ${response.status}`);
    const result = await response.json();
    if (mine !== run) return;
    show(result, message.hasHeaders);
    $("status").textContent = "";
  } catch (error) {
    if (mine !== run) return;
    $("status").textContent = `Could not check this message: ${error.message || "unknown error"}.`;
  }
  $("again").hidden = false;
}

Office.onReady(() => {
  $("again").addEventListener("click", check);
  $("save").addEventListener("click", () => {
    localStorage.setItem("counterphishKey", $("key").value.trim());
    $("key").value = "";
    $("settings").open = false;
    check();
  });
  // Re-check when the user pins the pane and switches messages.
  if (Office.context.requirements.isSetSupported("Mailbox", "1.5")) {
    Office.context.mailbox.addHandlerAsync(Office.EventType.ItemChanged, check);
  }
  check();
});
