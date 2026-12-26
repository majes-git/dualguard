"use strict";

const german = (navigator.language || "").startsWith("de");
const tr = (english, deutsch) => (german ? deutsch : english);
const registration = location.pathname.startsWith("/register/");
const title = document.getElementById("title");
const text = document.getElementById("text");
const button = document.getElementById("start");

document.documentElement.lang = german ? "de" : "en";
title.textContent = registration
  ? tr("Add a passkey", "Passkey einrichten")
  : tr("Log in to the VPN", "Am VPN anmelden");

function show(message, error) {
  text.textContent = message;
  text.classList.toggle("error", Boolean(error));
}

function decode(value) {
  const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

function encode(buffer) {
  const binary = String.fromCharCode(...new Uint8Array(buffer));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function post(step, body) {
  const response = await fetch(location.pathname + "/" + step, { method: "POST", body });
  const result = await response.json();
  if (result.error) throw new Error(result.error);
  return result;
}

const withIds = (list) => (list || []).map((c) => ({ ...c, id: decode(c.id) }));

async function register() {
  const { publicKey } = await post("options");
  publicKey.challenge = decode(publicKey.challenge);
  publicKey.user.id = decode(publicKey.user.id);
  publicKey.excludeCredentials = withIds(publicKey.excludeCredentials);
  const c = await navigator.credentials.create({ publicKey });
  return {
    id: c.id, rawId: encode(c.rawId), type: c.type,
    response: {
      clientDataJSON: encode(c.response.clientDataJSON),
      attestationObject: encode(c.response.attestationObject),
      transports: c.response.getTransports ? c.response.getTransports() : [],
    },
  };
}

async function login() {
  const { publicKey } = await post("options");
  publicKey.challenge = decode(publicKey.challenge);
  publicKey.allowCredentials = withIds(publicKey.allowCredentials);
  const c = await navigator.credentials.get({ publicKey });
  return {
    id: c.id, rawId: encode(c.rawId), type: c.type,
    response: {
      clientDataJSON: encode(c.response.clientDataJSON),
      authenticatorData: encode(c.response.authenticatorData),
      signature: encode(c.response.signature),
      userHandle: c.response.userHandle ? encode(c.response.userHandle) : undefined,
    },
  };
}

function explain(error) {
  if (error.message === "expired") {
    return registration
      ? tr("This link is no longer valid. Ask your administrator for a new one.", "Dieser Link gilt nicht mehr. Bitte den Administrator um einen neuen.")
      : tr("This login is no longer valid. Start again in DualGuard.", "Diese Anmeldung gilt nicht mehr. Starte sie in DualGuard neu.");
  }
  if (error.name === "NotAllowedError") return tr("The request was canceled or took too long.", "Der Vorgang wurde abgebrochen oder hat zu lange gedauert.");
  if (error.name === "InvalidStateError") return tr("This device already has a passkey for you.", "Auf diesem Gerät gibt es schon einen Passkey für dich.");
  return tr("That did not work. Try again.", "Das hat nicht geklappt. Versuche es noch einmal.");
}

async function run() {
  button.disabled = true;
  show(tr("Follow the instructions of your browser.", "Folge den Anweisungen deines Browsers."));
  try {
    const answer = await (registration ? register() : login());
    const { next } = await post("finish", JSON.stringify(answer));
    button.hidden = true;
    if (next) {
      show(tr("Confirmed. Going back to DualGuard…", "Bestätigt. Zurück zu DualGuard…"));
      location.replace(next);
    } else {
      show(tr("Done. You can now log in with this passkey and close this page.", "Fertig. Du kannst dich jetzt mit diesem Passkey anmelden und diese Seite schließen."));
    }
  } catch (error) {
    show(explain(error), true);
    button.disabled = false;
    button.hidden = error.message === "expired";
  }
}

button.textContent = registration ? tr("Add passkey", "Passkey einrichten") : tr("Use passkey", "Passkey verwenden");
button.addEventListener("click", run);
if (!window.PublicKeyCredential) {
  show(tr("This browser does not support passkeys.", "Dieser Browser unterstützt keine Passkeys."), true);
} else {
  show(registration
    ? tr("With the passkey you confirm your VPN login, for example with your fingerprint.", "Mit dem Passkey bestätigst du deine VPN-Anmeldung, zum Beispiel per Fingerabdruck.")
    : tr("Confirm the login that you started in DualGuard on this computer.", "Bestätige die Anmeldung, die du an diesem Computer in DualGuard gestartet hast."));
  button.hidden = false;
  button.focus();
}
