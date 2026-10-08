"use strict";

const form = document.getElementById("form");
const url = document.getElementById("url");
const token = document.getElementById("token");
const status = document.getElementById("status");

messenger.storage.local.get(["url", "token"]).then((saved) => {
  url.value = saved.url || "";
  token.value = saved.token || "";
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  let address;
  try {
    address = new URL(url.value.trim());
  } catch (e) {
    status.textContent = "Not a valid address.";
    return;
  }
  if (address.protocol !== "https:" && address.protocol !== "http:") {
    status.textContent = "The address must start with https:// or http://.";
    return;
  }
  const base = (address.origin + address.pathname).replace(/\/+$/, "");
  await messenger.storage.local.set({ url: base, token: token.value.trim() });
  url.value = base;
  status.textContent = "Saved.";
});
