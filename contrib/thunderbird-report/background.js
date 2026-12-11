"use strict";

const ITEMS = {
  "boxwatchr-spam": { kind: "spam", title: "boxwatchr: report as spam" },
  "boxwatchr-ham": { kind: "ham", title: "boxwatchr: report as not spam" },
};

for (const [id, item] of Object.entries(ITEMS)) {
  messenger.menus.create({ id, title: item.title, contexts: ["message_list"] });
}

function notify(message) {
  return messenger.notifications.create({ type: "basic", title: "boxwatchr", message });
}

// A selection of more than 100 messages comes in pages.
async function* messagesOf(list) {
  while (list) {
    yield* list.messages;
    list = list.id ? await messenger.messages.continueList(list.id) : null;
  }
}

// data_format exists since Thunderbird 115.3.2. Older versions only return a
// binary string, one character per byte.
async function rawMessage(id) {
  try {
    return await messenger.messages.getRaw(id, { data_format: "File" });
  } catch (e) {
    const binary = await messenger.messages.getRaw(id);
    return Uint8Array.from(binary, (c) => c.charCodeAt(0) & 0xff);
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function report(message, kind, settings) {
  const body = await rawMessage(message.id);
  // The server allows 60 reports a minute per token.
  for (let attempt = 0; ; attempt++) {
    const resp = await fetch(`${settings.url}/api/report?kind=${kind}`, {
      method: "POST",
      redirect: "error",
      credentials: "omit",
      headers: {
        Authorization: `Bearer ${settings.token}`,
        "Content-Type": "message/rfc822",
      },
      body,
    });
    if (resp.status === 429 && attempt < 3) {
      await sleep(61000);
      continue;
    }
    let result = {};
    try {
      result = await resp.json();
    } catch (e) {
      // Not JSON, for example an error page of a reverse proxy.
    }
    if (!resp.ok || !result.ok) {
      throw new Error(result.error || `HTTP ${resp.status}`);
    }
    return;
  }
}

messenger.menus.onClicked.addListener(async (info) => {
  const item = ITEMS[info.menuItemId];
  if (!item || !info.selectedMessages) {
    return;
  }
  const settings = await messenger.storage.local.get(["url", "token"]);
  if (!settings.url || !settings.token) {
    await notify("Set the boxwatchr address and API token in the add-on options first.");
    await messenger.runtime.openOptionsPage();
    return;
  }
  if (!settings.url.startsWith("https://")) {
    await notify("Update the boxwatchr address to HTTPS in the add-on options.");
    await messenger.runtime.openOptionsPage();
    return;
  }
  let done = 0;
  const failed = [];
  for await (const message of messagesOf(info.selectedMessages)) {
    try {
      await report(message, item.kind, settings);
      done++;
    } catch (e) {
      failed.push(`${message.subject || "(no subject)"}: ${e.message}`);
    }
  }
  const label = item.kind === "spam" ? "spam" : "not spam";
  let text = `${done} message(s) reported as ${label}.`;
  if (failed.length) {
    text += ` ${failed.length} failed. ${failed[0]}`;
    console.error("boxwatchr report failures", failed);
  }
  await notify(text);
});
