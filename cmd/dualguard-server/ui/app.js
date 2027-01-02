"use strict";

// The language of the browser, unless the administrator has chosen one.
const chosen = (() => {
  try { return localStorage.getItem("language"); } catch { return null; } // storage can be blocked
})();
const german = (chosen || navigator.language || "").startsWith("de");
const language = german ? "de" : "en";
const locale = german ? "de-DE" : "en-GB";
const tr = (english, deutsch) => (german ? deutsch : english);
const $ = (id) => document.getElementById(id);

const texts = {
  setup: tr("There is no access yet. Set it up on the server with", "Es gibt noch keinen Zugang. Richte ihn auf dem Server ein mit"),
  password: tr("Password", "Passwort"),
  code: tr("Code from the authenticator app", "Code aus der Authenticator-App"),
  login: tr("Log in", "Anmelden"),
  logout: tr("Log out", "Abmelden"),
  users: tr("Users", "Benutzer"),
  add: tr("Add user", "Benutzer anlegen"),
  name: tr("Name", "Name"),
  address: tr("Address", "Adresse"),
  status: tr("Status", "Status"),
  traffic: tr("Received / sent", "Empfangen / gesendet"),
  factor: tr("Second factor", "Zweiter Faktor"),
  nameHint: tr("Every device needs its own user. Letters, digits and _ . @ - are allowed.", "Jedes Gerät braucht einen eigenen Benutzer. Erlaubt sind Buchstaben, Ziffern und _ . @ -"),
  addressHint: tr("An address, a network like 10.10.21.0/24 for the next free address in it, or auto for the next free ones of the server. Separate several with commas.", "Eine Adresse, ein Netz wie 10.10.21.0/24 für die nächste freie Adresse darin oder auto für die nächsten freien des Servers. Mehrere mit Komma trennen."),
  withTOTP: tr("Codes from an authenticator app (otherwise only passkeys)", "Codes aus einer Authenticator-App (sonst nur Passkeys)"),
  mode: tr("Mode", "Modus"),
  strong: tr("Strong: DualGuard with a second factor", "Strong: DualGuard mit zweitem Faktor"),
  basic: tr("Basic: DualGuard without a second factor", "Basic: DualGuard ohne zweiten Faktor"),
  withWireGuard: tr("WireGuard: for the common WireGuard app", "WireGuard: für die normale WireGuard-App"),
  withCode: tr("Import with a one-time code", "Import per Einmal-Code"),
  codeHint: tr("The device makes its keys itself, so the code is worthless after the import. It needs DualGuard 2.0 or newer.", "Das Gerät erzeugt seine Schlüssel selbst, der Code ist nach dem Import wertlos. Nötig ist DualGuard 2.0 oder neuer."),
  newImport: tr("One-time code with QR code…", "Einmal-Code mit QR-Code…"),
  wireGuardHint: tr("Whoever has the QR code, the file or the unlocked device gets into the VPN, until you disable or remove the user.", "Wer den QR-Code, die Datei oder das entsperrte Gerät hat, kommt ins VPN, bis du den Benutzer sperrst oder entfernst."),
  basicHint: tr("Whoever has the profile or the unlocked device gets into the VPN, until you disable or remove the user.", "Wer das Profil oder das entsperrte Gerät hat, kommt ins VPN, bis du den Benutzer sperrst oder entfernst."),
  cancel: tr("Cancel", "Abbrechen"),
  create: tr("Add", "Anlegen"),
  close: tr("Close", "Schließen"),
  profile: tr("Profile", "Profil"),
  download: tr("Download profile", "Profil herunterladen"),
  newProfile: tr("New profile…", "Neues Profil…"),
  totp: tr("Authenticator app", "Authenticator-App"),
  secret: tr("Or type this secret:", "Oder dieses Geheimnis eintippen:"),
  showQR: tr("Show QR code", "QR-Code anzeigen"),
  newTOTP: tr("New secret…", "Neues Geheimnis…"),
  linkHint: tr("The link works once, for 24 hours or until the server restarts. Send it over a secure channel.", "Der Link gilt einmal, 24 Stunden lang oder bis zum Neustart des Servers. Schicke ihn über einen sicheren Weg."),
  passkeyLink: tr("Create link", "Link erzeugen"),
  passkeyRemove: tr("Delete passkeys…", "Passkeys löschen…"),
  biometrics: tr("Login without a browser", "Anmeldung ohne Browser"),
  biometricsText: tr("The user sets up Touch ID, Windows Hello and security keys in the app. The name is that of the computer.", "Touch ID, Windows Hello und Sicherheitsschlüssel richtet der Benutzer in der App ein. Der Name ist der des Computers."),
  kick: tr("End session", "Sitzung beenden"),
  disable: tr("Disable…", "Sperren…"),
  enable: tr("Enable", "Entsperren"),
  remove: tr("Remove user…", "Benutzer entfernen…"),
};

document.documentElement.lang = language;
for (const button of document.querySelectorAll(".language")) {
  button.textContent = tr("Deutsch", "English");
  button.lang = tr("de", "en");
  button.addEventListener("click", () => {
    try { localStorage.setItem("language", tr("de", "en")); } catch { return; }
    location.reload();
  });
}
for (const element of document.querySelectorAll("[data-text]")) element.textContent = texts[element.dataset.text];
$("search").placeholder = tr("Search", "Suchen");
$("search").setAttribute("aria-label", $("search").placeholder);
$("link-url").setAttribute("aria-label", "Link");
$("profile-qr-image").alt = tr("QR code with the profile", "QR-Code mit dem Profil");
$("import-text").setAttribute("aria-label", tr("One-time code as text", "Einmal-Code als Text"));
$("qr-image").alt = tr("QR code for the authenticator app", "QR-Code für die Authenticator-App");

let users = [];
let passkeys = false; // the server offers them
let selected = null; // name of the user in the dialog
let timer = 0;

class Failure extends Error {
  constructor(status, body) {
    super(body.error || String(status));
    this.status = status;
    this.body = body;
  }
}

async function request(method, path, body) {
  let response;
  try {
    response = await fetch(path, { method, body: body && JSON.stringify(body) });
  } catch {
    throw new Failure(0, { error: tr("The server does not answer.", "Der Server antwortet nicht.") });
  }
  const answer = response.status === 204 ? {} : await response.json().catch(() => ({}));
  if (response.ok) return answer;
  if (response.status === 401 && path !== "/session") showLogin();
  throw new Failure(response.status, answer);
}

// explain translates the mistakes that an administrator can make.
function explain(e) {
  if (!german) return e.message;
  for (const [pattern, text] of [
    [/address (\S+) is used twice/, "Die Adresse $1 ist schon vergeben."],
    [/address (\S+) is outside of the networks/, "Die Adresse $1 liegt außerhalb der Netze unter „Address“ in der Konfiguration."],
    [/^the user needs an (IPv\d) address/, "Der Benutzer braucht auch eine $1-Adresse, um den Server zu erreichen."],
    [/^the user needs an address/, "Bitte eine Adresse oder auto eingeben."],
    [/^auto needs a network/, "auto geht nicht, weil der Server unter „Address“ nur einzelne Adressen hat. Bitte eine Adresse oder ein Netz eingeben."],
    [/address (\S+) is not possible/, "Die Adresse $1 ist nicht möglich."],
    [/^(\S+) is not a network/, "$1 ist kein Netz. Der hintere Teil der Adresse muss 0 sein."],
    [/^no free address/, "Es ist keine Adresse mehr frei."],
    [/^"(.*?)" is not a valid address/, "„$1“ ist keine gültige Adresse."],
  ]) {
    const found = e.message.match(pattern);
    if (found) return text.replace("$1", () => found[1]);
  }
  return e.message;
}

const userPath = (name, rest = "") => "/v1/users/" + encodeURIComponent(name) + rest;

const profilePath = (name) => userPath(name, "/profile?language=" + language);

// act runs a request of a dialog, shows its error there and blocks its buttons.
async function act(dialog, action) {
  const error = dialog.querySelector(".error");
  const buttons = [...dialog.querySelectorAll("button:not(.close):not(:disabled)")];
  error.textContent = "";
  for (const b of buttons) b.disabled = true;
  try {
    await action();
  } catch (e) {
    if (!(e instanceof Failure)) console.error(e);
    error.textContent = e.status === 404 ? tr("This user no longer exists.", "Diesen Benutzer gibt es nicht mehr.") : explain(e);
  } finally {
    for (const b of buttons) b.disabled = false;
  }
}

function ask(title, text, button) {
  $("confirm-title").textContent = title;
  $("confirm-text").textContent = text;
  $("confirm-yes").textContent = button;
  const dialog = $("confirm");
  dialog.returnValue = "";
  dialog.showModal();
  return new Promise((resolve) => dialog.addEventListener("close", () => resolve(dialog.returnValue === "yes"), { once: true }));
}
$("confirm-yes").addEventListener("click", () => $("confirm").close("yes"));

for (const button of document.querySelectorAll("dialog .close")) {
  button.addEventListener("click", () => button.closest("dialog").close());
}

// Login

function showLogin() {
  clearTimeout(timer);
  for (const dialog of document.querySelectorAll("dialog[open]")) dialog.close();
  users = [];
  $("list").replaceChildren();
  $("app").hidden = true;
  $("login").hidden = false;
  $("password").focus();
}

function explainLogin(e) {
  const minutes = Math.ceil((e.body.retry_after || 0) / 60);
  switch (e.body.error) {
    case "wrong": return tr("The password or the code is wrong.", "Passwort oder Code ist falsch.");
    case "reused": return tr("This code was already used. Wait for the next one.", "Dieser Code wurde schon benutzt. Warte auf den nächsten.");
    case "locked": return tr(`Too many attempts. Try again in ${minutes} min.`, `Zu viele Versuche. Versuche es in ${minutes} Min. noch einmal.`);
    case "setup": return texts.setup + " dualguard-server ui setup";
  }
  return e.message;
}

$("code").addEventListener("input", () => {
  const field = $("code");
  field.value = field.value.replace(/\D/g, "").slice(0, 6);
  field.scrollLeft = 0;
  if (field.value.length === 6 && $("password").value) $("login").requestSubmit();
});

$("login").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("login").querySelector("button");
  if (button.disabled) return;
  button.disabled = true;
  $("login-error").textContent = "";
  try {
    await request("POST", "/session", { password: $("password").value, code: $("code").value });
    $("login").reset();
    await start();
  } catch (e) {
    $("login-error").textContent = explainLogin(e);
    $("code").value = "";
    $(e.body.error === "wrong" ? "password" : "code").focus();
  } finally {
    button.disabled = false;
  }
});

$("logout").addEventListener("click", async () => {
  await request("DELETE", "/session").catch(() => {});
  showLogin();
});

// List

function bytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  for (; n >= 1000 && i < units.length - 1; i++) n /= 1000;
  return n.toLocaleString(locale, { maximumFractionDigits: i && n < 10 ? 1 : 0 }) + " " + units[i];
}

function state(u) {
  if (!u.enabled) return { kind: "locked", text: tr("Disabled", "Gesperrt") };
  if (u.import_until) {
    return new Date(u.import_until) > Date.now()
      ? { kind: "off", text: tr("Not imported yet", "Noch nicht importiert") }
      : { kind: "off", text: tr("One-time code expired", "Einmal-Code abgelaufen") };
  }
  if (u.connected) return { kind: "on", text: tr("Connected", "Verbunden") };
  if (u.logged_in) return { kind: "idle", text: tr("Logged in, not reachable", "Angemeldet, nicht erreichbar") };
  return { kind: "off", text: tr("Not connected", "Nicht verbunden") };
}

const kindName = (key) => ({ passkey: "Passkey", touch_id: "Touch ID", windows_hello: "Windows Hello", android_biometrics: tr("Android biometrics", "Android-Biometrie"), security_key: tr("Security key", "Sicherheitsschlüssel"), hardware_key: tr("Hardware key", "Hardware-Schlüssel") })[key.kind] || key.kind;

function factor(u) {
  if (u.wireguard) return tr("none (WireGuard app)", "keiner (WireGuard-App)");
  if (u.mode === "basic") return tr("none (Basic)", "keiner (Basic)");
  const list = u.totp ? ["TOTP"] : [];
  if (u.passkeys) list.push(u.passkeys === 1 ? "1 Passkey" : `${u.passkeys} Passkeys`);
  list.push(...new Set(u.biometric_keys.map(kindName)));
  return list.join(", ") || tr("none", "keiner");
}

function make(tag, text, className) {
  const element = document.createElement(tag);
  element.textContent = text;
  if (className) element.className = className;
  return element;
}

function render() {
  const wanted = $("search").value.trim().toLowerCase();
  const shown = users.filter((u) => [u.name, ...u.addresses].some((s) => s.toLowerCase().includes(wanted)));
  const focused = document.activeElement?.dataset?.user;
  $("list").replaceChildren(...shown.map((u) => {
    const row = document.createElement("tr");
    const name = document.createElement("td");
    const button = make("button", u.name);
    button.dataset.user = u.name;
    name.append(button);
    const s = state(u);
    const status = document.createElement("td");
    status.append(make("span", s.text, "state " + s.kind));
    row.append(name, make("td", u.addresses.join(", ")), status,
      make("td", u.connected || u.logged_in ? `${bytes(u.bytes_received)} / ${bytes(u.bytes_sent)}` : "–", "wide"),
      make("td", factor(u), "wide"));
    row.addEventListener("click", () => openUser(u.name));
    if (u.name === focused) queueMicrotask(() => button.focus());
    return row;
  }));
  const connected = users.filter((u) => state(u).kind === "on").length;
  $("summary").textContent = tr(`${users.length} in total, ${connected} connected`, `${users.length} insgesamt, ${connected} verbunden`);
  $("empty").hidden = shown.length > 0;
  $("empty").textContent = users.length ? tr("No user matches the search.", "Kein Benutzer passt zur Suche.") : tr("There are no users yet.", "Es gibt noch keine Benutzer.");
  if (selected) renderFacts();
}
$("search").addEventListener("input", render);

async function refresh() {
  clearTimeout(timer);
  try {
    users = (await request("GET", "/v1/users")).users;
    $("list-error").textContent = "";
    render();
  } catch (e) {
    if (e.status === 401) return;
    $("list-error").textContent = e.message;
  }
  clearTimeout(timer);
  timer = setTimeout(refresh, 5000);
}

// One user

function renderFacts() {
  const u = users.find((user) => user.name === selected);
  if (!u) return;
  const time = (t) => new Date(t).toLocaleString(locale, { dateStyle: "medium", timeStyle: "short" });
  const facts = [[texts.status, state(u).text], [texts.address, u.addresses.join(", ")]];
  if (u.connected || u.logged_in) {
    if (u.endpoint) facts.push([tr("Connects from", "Verbunden von"), u.endpoint]);
    facts.push([texts.traffic, `${bytes(u.bytes_received)} / ${bytes(u.bytes_sent)}`]);
    if (u.session_ends) facts.push([tr("Session ends", "Sitzung endet"), time(u.session_ends)]);
  }
  if (u.forbidden_2fa.length) facts.push([tr("Forbidden", "Verboten"), u.forbidden_2fa.map((kind) => kindName({ kind })).join(", ")]);
  $("facts").replaceChildren(...facts.flatMap(([key, value]) => [make("dt", key), make("dd", value)]));

  $("download").hidden = !u.profile_stored;
  $("show-profile-qr").hidden = !u.wireguard || !u.profile_stored || !$("profile-qr").hidden;
  $("new-profile").classList.toggle("primary", !u.profile_stored && !u.import_until);
  $("new-import").classList.toggle("primary", !!u.import_until && $("profile-qr").hidden);
  $("new-import").hidden = u.wireguard;
  const device = u.mode !== "strong";
  $("profile-text").textContent = u.import_until && !$("profile-qr").hidden
    ? tr(`Scan the QR code with DualGuard, or save the text as a file with the ending .dgconf and import that. It works once, until ${time(u.import_until)}, and is shown only now.`, `Scanne den QR-Code mit DualGuard, oder speichere den Text als Datei mit der Endung .dgconf und importiere sie. Er gilt einmal, bis ${time(u.import_until)}, und ist nur jetzt zu sehen.`)
    : u.import_until
    ? tr("The device has not imported its one-time code yet. The server cannot show it again, but it can make a new one.", "Das Gerät hat seinen Einmal-Code noch nicht importiert. Der Server kann ihn nicht noch einmal anzeigen, aber einen neuen erzeugen.")
    : u.profile_stored && u.mode === "basic"
    ? tr("Import this file in DualGuard. Send it over a secure channel. A phone can scan a QR code with a one-time code instead. ", "Importiere diese Datei in DualGuard. Schicke sie über einen sicheren Weg. Ein Handy kann stattdessen einen QR-Code mit einem Einmal-Code scannen. ") + texts.basicHint
    : u.profile_stored && u.wireguard
    ? tr("Scan the QR code with the WireGuard app or import the file there. ", "Scanne den QR-Code mit der WireGuard-App oder importiere dort die Datei. ") + texts.wireGuardHint
    : u.profile_stored
    ? tr("The user imports this file in DualGuard. Send it over a secure channel, and not together with the QR code for the authenticator app. A phone can scan a QR code with a one-time code instead.", "Der Benutzer importiert diese Datei in DualGuard. Schicke sie über einen sicheren Weg und nicht zusammen mit dem QR-Code für die Authenticator-App. Ein Handy kann stattdessen einen QR-Code mit einem Einmal-Code scannen.")
    : tr("The server does not have the private key of this user, so it cannot show the profile. A new profile solves that.", "Der Server hat den privaten Schlüssel dieses Benutzers nicht und kann das Profil darum nicht anzeigen. Ein neues Profil löst das.");
  $("totp-text").textContent = u.totp
    ? tr("The user scans the QR code once with the authenticator app.", "Der Benutzer scannt den QR-Code einmal mit der Authenticator-App.")
    : tr("This user can only log in with a passkey.", "Dieser Benutzer kann sich nur mit einem Passkey anmelden.");
  $("totp").hidden = device;
  $("show-qr").hidden = !u.totp || !$("qr").hidden;
  $("passkeys").hidden = !passkeys || device || !!u.import_until;
  const forbidden = u.forbidden_2fa.includes("passkey");
  $("passkey-link").hidden = forbidden;
  if (forbidden) $("link").hidden = true;
  $("passkey-text").textContent = forbidden
    ? tr("Passkeys are forbidden for this user.", "Passkeys sind für diesen Benutzer verboten.")
      + (u.passkeys ? tr(` Set up, but without effect: ${u.passkeys}.`, ` Eingerichtet, aber ohne Wirkung: ${u.passkeys}.`) : "")
    : u.passkeys
    ? tr(`Passkeys: ${u.passkeys}.`, `Eingerichtete Passkeys: ${u.passkeys}.`)
    : tr("No passkey yet. The link opens a page where the user adds one.", "Noch kein Passkey. Der Link öffnet eine Seite, auf der der Benutzer einen einrichtet.");
  $("passkey-remove").hidden = !u.passkeys;
  $("biometrics").hidden = !u.biometric_keys.length;
  const keys = JSON.stringify([u.name, u.biometric_keys]);
  if ($("biometric-list").dataset.keys !== keys) $("biometric-list").replaceChildren(...u.biometric_keys.map((key) => {
    const row = make("li", "");
    const button = make("button", tr("Delete…", "Löschen…"));
    button.setAttribute("aria-label", tr(`Delete ${key.name}`, `${key.name} löschen`));
    button.addEventListener("click", () => act($("user"), () => removeBiometric(u.name, key)));
    const unproved = key.kind === "windows_hello" && !key.tpm ? tr(", without proof from the TPM", ", ohne Nachweis vom TPM") : "";
    row.append(make("span", tr(`${key.name}, ${kindName(key)} since ${time(key.added)}`, `${key.name}, ${kindName(key)} seit ${time(key.added)}`) + unproved), button);
    return row;
  }));
  $("biometric-list").dataset.keys = keys;
  $("kick").hidden = !u.logged_in;
  $("disable").hidden = !u.enabled;
  $("enable").hidden = u.enabled;
}

function openUser(name) {
  selected = name;
  $("user-name").textContent = name;
  $("user").querySelector(".error").textContent = "";
  hideSecrets();
  renderFacts();
  $("user").showModal();
}

function hideSecrets() {
  $("qr").hidden = $("profile-qr").hidden = $("link").hidden = true;
  $("qr-image").removeAttribute("src");
  $("profile-qr-image").removeAttribute("src");
  $("import-text").hidden = true;
  $("qr-key").textContent = $("import-text").value = "";
  $("qr-key").textContent = $("link-url").value = "";
}

$("user").addEventListener("close", () => {
  selected = null;
  hideSecrets();
});

function showQR(secrets) {
  $("qr-image").src = "data:image/png;base64," + secrets.totp_qr;
  $("qr-key").textContent = secrets.totp_key.replace(/(.{4})(?=.)/g, "$1 ");
  $("qr").hidden = false;
  $("show-qr").hidden = true;
}

function showProfileQR(secrets) {
  $("profile-qr-image").src = "data:image/png;base64," + secrets.qr;
  $("profile-qr").hidden = false;
  $("show-profile-qr").hidden = true;
  $("import-text").hidden = !secrets.import;
  $("import-text").value = secrets.import || "";
  renderFacts();
}

function download(secrets) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([secrets.profile], { type: "application/octet-stream" }));
  link.download = secrets.file;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
}

const onUser = (id, action) => $(id).addEventListener("click", () => act($("user"), () => action(selected)));

onUser("download", async (name) => download(await request("GET", profilePath(name))));

onUser("show-profile-qr", async (name) => showProfileQR(await request("GET", profilePath(name))));

onUser("new-profile", (name) => newProfile(name, false));

onUser("new-import", (name) => newProfile(name, true));

async function newProfile(name, code) {
  const user = users.find((u) => u.name === name);
  const device = user?.mode !== "strong";
  if (!user?.import_until && !await ask(
    code ? tr(`Create a new one-time code for ${name}?`, `Neuen Einmal-Code für ${name} erstellen?`) : tr(`Create a new profile for ${name}?`, `Neues Profil für ${name} erstellen?`),
    device ? tr("The old profile stops working at once. The device has to import the new one.", "Das alte Profil gilt sofort nicht mehr. Das Gerät muss das neue importieren.") : tr("The old profile stops working at once, the session ends, and passkeys and Touch ID are deleted. The authenticator app stays as it is.", "Das alte Profil gilt sofort nicht mehr, die Sitzung endet, und Passkeys und Touch ID werden gelöscht. Die Authenticator-App bleibt eingerichtet."),
    tr("Create", "Erstellen"))) return;
  const secrets = await request("POST", profilePath(name) + (code ? "&code" : ""));
  hideSecrets();
  await refresh();
  if (code || user?.wireguard) showProfileQR({ qr: secrets.qr, import: secrets.import });
  else download(secrets);
}

onUser("show-qr", async (name) => showQR(await request("GET", profilePath(name))));

onUser("new-totp-secret", async (name) => {
  if (!await ask(
    tr(`Create a new secret for ${name}?`, `Neues Geheimnis für ${name} erstellen?`),
    tr("The codes of the old one stop working at once and the session ends. The user has to scan the new QR code.", "Die Codes des alten gelten sofort nicht mehr und die Sitzung endet. Der Benutzer muss den neuen QR-Code scannen."),
    tr("Create", "Erstellen"))) return;
  await request("POST", userPath(name, "/totp"));
  await refresh();
  showQR(await request("GET", profilePath(name)));
});

onUser("passkey-link", async (name) => {
  $("link-url").value = (await request("POST", userPath(name, "/passkey-link"))).url;
  $("link").hidden = false;
  $("link-url").select();
});

onUser("passkey-remove", async (name) => {
  if (!await ask(
    tr(`Delete the passkeys of ${name}?`, `Passkeys von ${name} löschen?`),
    tr("The user can no longer log in with them.", "Der Benutzer kann sich damit nicht mehr anmelden."),
    tr("Delete", "Löschen"))) return;
  await request("DELETE", userPath(name, "/passkeys"));
  await refresh();
});

async function removeBiometric(name, key) {
  if (!await ask(
    tr(`Delete ${kindName(key)} of ${key.name}?`, `${kindName(key)} von ${key.name} löschen?`),
    tr("The user can no longer log in with it.", "Der Benutzer kann sich damit nicht mehr anmelden."),
    tr("Delete", "Löschen"))) return;
  await request("DELETE", userPath(name, "/biometric-keys/" + encodeURIComponent(key.id)));
  await refresh();
}

onUser("kick", async (name) => {
  await request("DELETE", userPath(name, "/session"));
  await refresh();
});

onUser("disable", async (name) => {
  if (!await ask(
    tr(`Disable ${name}?`, `${name} sperren?`),
    tr("The session ends and the user cannot log in until you enable them again. The profile and the second factors stay.", "Die Sitzung endet und der Benutzer kommt nicht mehr ins VPN, bis du ihn entsperrst. Profil und zweiter Faktor bleiben erhalten."),
    tr("Disable", "Sperren"))) return;
  await request("PATCH", userPath(name), { enabled: false });
  await refresh();
});

onUser("enable", async (name) => {
  await request("PATCH", userPath(name), { enabled: true });
  await refresh();
});

onUser("remove", async (name) => {
  if (!await ask(
    tr(`Remove ${name}?`, `${name} entfernen?`),
    tr("The session ends and the profile stops working. This cannot be undone.", "Die Sitzung endet und das Profil gilt nicht mehr. Das lässt sich nicht rückgängig machen."),
    tr("Remove", "Entfernen"))) return;
  await request("DELETE", userPath(name));
  $("user").close();
  await refresh();
});

// New user

$("add").addEventListener("click", () => {
  const dialog = $("create");
  dialog.querySelector("form").reset();
  dialog.querySelector(".error").textContent = "";
  chooseKind();
  dialog.showModal();
});

function chooseKind() {
  const mode = $("new-mode").value;
  $("mode-hint").textContent = { basic: texts.basicHint, wireguard: texts.wireGuardHint }[mode] || "";
  $("mode-hint").hidden = mode === "strong";
  $("code-row").hidden = $("code-hint").hidden = mode === "wireguard";
  $("totp-row").hidden = mode !== "strong" || !passkeys;
}
$("new-mode").addEventListener("change", chooseKind);

$("create").querySelector("form").addEventListener("submit", (event) => {
  event.preventDefault();
  act($("create"), async () => {
    const name = $("new-name").value;
    const addresses = $("new-address").value.split(",").map((s) => s.trim()).filter(Boolean);
    const mode = $("new-mode").value;
    const totp = mode === "strong" && $("new-totp").checked;
    const code = mode !== "wireguard" && $("new-code").checked;
    let created;
    try {
      created = await request("POST", "/v1/users", { name, addresses, totp, mode, import_code: code, language });
    } catch (e) {
      if (e.status === 409) e.message = tr("This name already exists.", "Diesen Namen gibt es schon.");
      throw e;
    }
    await refresh();
    $("create").close();
    openUser(name);
    if (code) showProfileQR({ qr: created.qr, import: created.import });
    if (totp || mode === "wireguard") act($("user"), async () => (totp ? showQR : showProfileQR)(await request("GET", profilePath(name))));
  });
});

// Start

async function start() {
  const session = await request("GET", "/session");
  $("setup").hidden = session.setup;
  if (!session.valid) return showLogin();
  passkeys = session.passkeys;
  $("endpoint").textContent = session.endpoint;
  $("login").hidden = true;
  $("app").hidden = false;
  await refresh();
}

start().catch((e) => {
  showLogin();
  $("login-error").textContent = e.message;
});
