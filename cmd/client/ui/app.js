const byId = id => document.getElementById(id);
const backend = () => window.go.main.App;
const sessions = new Map();
const modeNames = ["ECB", "CBC", "PCBC", "CFB", "OFB", "CTR", "Random Delta"];
const paddingNames = ["Zeros", "ANSI X.923", "PKCS7", "ISO 10126"];
const progress = new Map();
const pauses = new Map();
let user = "";
let selected = 0;
let file = "";
let historyCursor = 0;
const drafts = new Map();
let generation = 0;

let statusSource = null;

function reportError(error, receiving = false, polling = false) {
  const message = String(error?.message ?? error).trim();
  if (/\bcontext cancell?ed$/i.test(message)) return;

  const network = /https?:\/\/|context deadline exceeded|timeout|connection (reset|refused|closed)|broken pipe|network is unreachable|unexpected EOF|^EOF$|^50[234]\b|bad gateway|service unavailable|<html|<!doctype/i;
  if (network.test(message)) {
    let interrupted = receiving || (selected !== 0 && statusSource === selected);
    for (const p of polling ? progress.values() : []) {
      if (p.Direction !== "in" || !active.has(p.Stage) || pauses.has(p.Room)) continue;
      p.Stage = "offline";
      if (p.Room === selected) interrupted = true;
    }
    show(interrupted
      ? "Соединение прервано. Получение файла остановлено."
      : "Не удалось связаться с сервером. Проверьте подключение.", true);
    statusSource = interrupted ? selected : 0;
    if (interrupted) updateProgress();
    return;
  }

  const readable = /^[А-ЯЁа-яё][^<>\r\n]{0,180}$/.test(message);
  show(readable ? message : "Не удалось выполнить операцию. Повторите попытку.", true);
}

function show(text, error = false, notice = null) {
  statusSource = notice;
  const dialog = byId("settings");
  (dialog.open ? dialog : document.body).append(byId("status"));
  byId("status").textContent = text;
  byId("status").classList.toggle("error", error);
}

function button(label, action) {
  const node = document.createElement("button");
  node.type = "button";
  node.textContent = label;
  node.onclick = () => run(action);
  return node;
}

async function run(action) {
  show("");
  try {
    await action();
  } catch (error) {
    reportError(error);
  }
}

const auth = byId("auth");
auth.elements.server.onchange = () => {
  const custom = auth.elements.server.value === "custom";
  byId("custom-address").hidden = !custom;
  auth.elements.address.disabled = !custom;
  if (custom) auth.elements.address.focus();
};

function authValues() {
  const form = auth.elements;
  const address = form.server.value === "custom" ? form.address.value.trim() : form.server.value;
  return [address, form.login.value, form.password.value];
}

byId("auth").onsubmit = event => {
  event.preventDefault();
  run(async () => {
    const values = authValues();
    await backend().Login(...values);
    user = values[1];
    generation++;
    byId("account").textContent = user;
    byId("auth").elements.password.value = "";
    byId("auth").hidden = true;
    byId("workspace").hidden = false;
    byId("logout").hidden = false;
    const session = generation;
    const pending = await backend().Pending();
    if (session !== generation) return;
    for (const p of pending || []) progress.set(transferKey(p), p);
    await refresh();
  });
};
byId("register").onclick = () => run(async () => {
  if (!auth.reportValidity()) return;
  await backend().Register(...authValues());
  show("Пользователь зарегистрирован. Выполните вход.");
});
byId("logout").onclick = () => run(async () => {
  await backend().Logout();
  user = "";
  show("");
  generation++;
  selected = 0;
  progress.clear();
  pauses.clear();
  sessions.clear();
  drafts.clear();
  directoryKey = "";
  byId("contacts").replaceChildren();
  byId("rooms").replaceChildren();
  byId("create").elements.peer.replaceChildren();
  byId("contact-form").reset();
  byId("message-form").reset();
  switchTab(false);
  chooseFile("");
  byId("auth").hidden = false;
  byId("workspace").hidden = true;
  byId("logout").hidden = true;
  byId("chat-panel").hidden = true;
  byId("account").textContent = "";
  byId("messages").replaceChildren();
  historyCursor = 0;
});

let directoryKey = "";
let contactsOpen = false;
let following = true;

function filterList() {
  const query = byId("search").value.trim().toLowerCase();
  const list = byId(contactsOpen ? "contacts" : "rooms");
  let visible = 0;
  for (const item of list.children) {
    item.hidden = !item.dataset.login.toLowerCase().includes(query);
    if (!item.hidden) visible++;
  }
  byId("no-results").textContent = visible ? "" : query ? "Ничего не найдено" :
    contactsOpen ? "Добавьте контакт по логину" : "Пока нет чатов";
}

function switchTab(contacts) {
  contactsOpen = contacts;
  byId("show-rooms").setAttribute("aria-pressed", !contacts);
  byId("show-contacts").setAttribute("aria-pressed", contacts);
  byId("contacts").hidden = byId("contact-form").hidden = !contacts;
  byId("rooms").hidden = contacts;
  byId("search").value = "";
  byId("directory").scrollTop = 0;
  filterList();
}
byId("search").oninput = filterList;
byId("show-rooms").onclick = () => switchTab(false);
byId("show-contacts").onclick = () => switchTab(true);

function newChat(login) {
  const peers = byId("create").elements.peer;
  if (!peers.length) {
    switchTab(true);
    byId("contact-form").elements.login.focus();
    show("Для создания чата нужен подтверждённый контакт.");
    return;
  }
  if (login) peers.value = login;
  else if (!peers.value) peers.selectedIndex = 0;
  byId("settings").showModal();
}
byId("new-chat").onclick = () => newChat();
byId("dismiss").onclick = () => byId("settings").close();
byId("settings").onclose = () => document.body.append(byId("status"));

function presence(room) {
  if (room.Connected) return room.PeerConnected ?
    ["online", "Оба в чате"] : ["waiting", "Вы в чате · ждём собеседника"];
  return room.PeerConnected ? ["invited", "В чате только собеседник"] : ["offline", "Оба отключены"];
}

function entry(list, login, label, status, color, action) {
  const item = document.createElement("li");
  item.dataset.login = login;
  const control = action ? button("", action) : document.createElement("div");
  control.className = "entry";
  const avatar = document.createElement("span");
  avatar.className = "avatar";
  avatar.textContent = Array.from(login)[0]?.toUpperCase() || "?";
  avatar.setAttribute("aria-hidden", "true");
  const info = document.createElement("span");
  const name = document.createElement("strong");
  name.textContent = label;
  name.title = label;
  const hint = document.createElement("small");
  hint.className = color;
  hint.textContent = status;
  info.append(name, hint);
  control.append(avatar, info);
  item.append(control);
  list.append(item);
  return item;
}

function renderDirectory(contacts, rooms) {
  // Keep focus, scroll position and the open contact picker intact between polls.
  const key = JSON.stringify([contacts, selected, rooms.map(r =>
    [r.ID, r.Peer, r.Options.Algorithm, r.Connected, r.PeerConnected])]);
  if (key === directoryKey) return;
  directoryKey = key;
  byId("requests").textContent = contacts.filter(c => c.State === "incoming").length || "";
  const list = byId("contacts");
  list.replaceChildren();
  const peers = byId("create").elements.peer;
  const previous = peers.value;
  peers.replaceChildren();
  for (const { Login, State } of contacts) {
    const accepted = State === "accepted";
    const incoming = State === "incoming";
    const item = entry(list, Login, Login, accepted ? "＋ Создать чат" :
      incoming ? "Входящий запрос" : "Запрос отправлен", accepted ? "invited" : "waiting",
      accepted ? () => newChat(Login) : null);
    if (accepted) peers.add(new Option(Login, Login));
    const choices = incoming ? [["Принять", "accept"], ["Отклонить", "reject"]] :
      accepted ? [["Удалить", "remove"]] : [];
    for (const [label, action] of choices) {
      item.append(button(label, async () => {
        await backend().Contact(Login, action);
        await refresh();
      }));
    }
  }
  if (previous && (byId("settings").open || [...peers.options].some(o => o.value === previous))) {
    peers.value = previous;
  }
  byId("rooms").replaceChildren();
  for (const room of rooms) {
    const [color, status] = presence(room);
    const item = entry(byId("rooms"), room.Peer, room.Peer + " · №" + room.ID,
      status, color, () => selectRoom(room.ID));
    item.firstChild.title = room.Options.Algorithm;
    item.firstChild.setAttribute("aria-current", room.ID === selected);
  }
  filterList();
}

function selectRoom(id) {
  if (selected !== id) {
    const input = byId("message-form").elements.text;
    if (selected) {
      if (input.value) drafts.set(selected, input.value);
      else drafts.delete(selected);
    }
    selected = id;
    byId("chat-panel").hidden = true;
    historyCursor = 0;
    byId("messages").replaceChildren();
    input.value = drafts.get(id) || "";
    chooseFile("");
    updateProgress();
  }
  return refresh();
}

let refreshRequest = 0;
async function refresh() {
  const request = ++refreshRequest;
  const currentGeneration = generation;
  const [contacts, rooms] = await Promise.all([backend().Contacts(), backend().Rooms()]);
  if (request !== refreshRequest || currentGeneration !== generation || !user) return;
  if (statusSource !== null) show("");
  for (const p of progress.values()) {
    if (p.Stage === "offline") p.Stage = "waiting";
  }
  const current = new Map((rooms || []).map(room => [room.ID, room]));
  for (const id of pauses.keys()) {
    if (!current.get(id)?.Connected) pauses.delete(id);
  }
  sessions.clear();
  for (const room of current.values()) sessions.set(room.ID, room.Session);
  for (const [key, p] of progress) {
    const room = current.get(p.Room);
    if (!room?.Connected || room.Session !== p.Session) progress.delete(key);
  }
  renderDirectory(contacts || [], rooms || []);
  const room = (rooms || []).find(room => room.ID === selected);
  byId("chat-panel").hidden = !room;
  byId("empty").hidden = !!room;
  if (!room) {
    if (statusSource === selected) show("");
    selected = 0;
    return;
  }
  byId("peer").textContent = room.Peer + " · №" + room.ID;
  byId("peer").title = room.Peer;
  const [color, status] = presence(room);
  byId("presence").className = color;
  byId("presence").textContent = status;
  const options = room.Options;
  byId("state").textContent = [options.Algorithm, modeNames[options.Mode], paddingNames[options.Padding]].join(" · ");
  byId("join").hidden = room.Connected;
  byId("resume").hidden = byId("leave").hidden = !room.Connected;
  updatePause();
  byId("leave-both").disabled = !room.Connected && !room.PeerConnected;
  byId("submit-message").disabled = !room.Connected || !room.PeerConnected;
  await loadMessages(room.ID, currentGeneration);
}

const scrollBox = byId("scroll");
function toBottom() {
  following = true;
  scrollBox.scrollTop = scrollBox.scrollHeight;
  byId("latest").hidden = true;
}
byId("latest").onclick = toBottom;
scrollBox.onscroll = () => {
  following = scrollBox.scrollHeight - scrollBox.scrollTop - scrollBox.clientHeight < 32;
  byId("latest").hidden = following;
};

const observer = new ResizeObserver(() => {
  if (following) toBottom();
});
observer.observe(scrollBox);
observer.observe(byId("messages"));

async function loadMessages(room, currentGeneration = generation, sent = false) {
  const messages = await backend().History(room, historyCursor) || [];
  if (room !== selected || currentGeneration !== generation) return;
  const stick = sent || !historyCursor || following;
  const batch = document.createDocumentFragment();
  for (const message of messages) {
 
    if (message.Cursor <= historyCursor) continue;
    const item = document.createElement("li");
    item.className = "message" + (message.Sender === user ? " mine" : "");
    const meta = document.createElement("small");
    meta.textContent = message.Sender + " · " + new Date(message.Created).toLocaleTimeString("ru-RU", {hour:"2-digit", minute:"2-digit"});
    item.append(meta);
    if (message.Kind === "text") {
      const text = document.createElement("p");
      text.textContent = message.Text;
      item.append(text);
    } else {
      const types = { png:"image/png", jpg:"image/jpeg", jpeg:"image/jpeg", gif:"image/gif", webp:"image/webp", bmp:"image/bmp" };
      const mime = types[message.Name.split(".").pop().toLowerCase()];
      if (mime) {
        const image = document.createElement("img");
        image.alt = message.Name;
        item.append(image);
        backend().File(room, message.ID).then(base64 => {
          if (base64) image.src = "data:" + mime + ";base64," + base64;
        }).catch(() => image.remove());
        image.onerror = () => image.remove();
      }
      item.append(button("Сохранить " + message.Name, () => backend().SaveFile(room, message.ID, message.Name)));
    }
    batch.append(item);
    historyCursor = message.Cursor;
  }
  if (batch.childElementCount) byId("messages").append(batch);

  if (stick && (sent || messages.length)) toBottom();
}

function chooseFile(path) {
  file = path;
  byId("file-name").textContent = path.split(/[\\/]/).pop();
  byId("message-form").elements.text.hidden = !!path;
  byId("clear").hidden = !path;
}

byId("contact-form").onsubmit = event => {
  event.preventDefault();
  run(async () => {
    await backend().Contact(event.target.elements.login.value, "request");
    event.target.reset();
    await refresh();
  });
};
byId("create").onsubmit = event => {
  event.preventDefault();
  run(async () => {
    const form = event.target.elements;
    const room = await backend().CreateRoom(form.peer.value, { Algorithm:form.algorithm.value, Mode:+form.mode.value, Padding:+form.padding.value });
    byId("settings").close();
    switchTab(false);
    await selectRoom(room.ID);
  });
};
byId("message-form").onsubmit = event => {
  event.preventDefault();
  run(async () => {
    const room = selected;
    const text = event.target.elements.text.value;
    const attachment = file;
    const session = generation;
    await backend().Send(room, text, attachment);
    if (session !== generation) return;
    if (drafts.get(room) === text) drafts.delete(room);
    if (selected === room) {
      if (event.target.elements.text.value === text) event.target.reset();
      chooseFile("");
      await loadMessages(room, session, true);
    }
  });
};
document.addEventListener("click", event => {
  if (!event.target.closest("summary")) byId("actions").open = false;
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape") byId("actions").open = false;
});
byId("resume").onclick = byId("join").onclick = () => run(async () => {
  const room = selected;
  await backend().Join(room);
  const pause = pauses.get(room);
  pauses.delete(room);
  if (selected === room) {
    updatePause();
    if (pause && Date.now() - pause.since >= queueLifetime) {
      show("Пауза длилась не менее 10 минут. Срок хранения некоторых фрагментов мог истечь.");
    }
  }
  await refresh();
});
for (const [id, action] of [["leave", "self"], ["leave-both", "both"], ["close", "close"]]) {
  byId(id).onclick = () => run(async () => {
    if (action === "close" && !window.confirm("Закрыть чат для обоих участников?")) return;
    const room = selected;
    await backend().Leave(room, action);
    pauses.delete(room);
    for (const [key, p] of progress) if (p.Room === room) progress.delete(key);
    await refresh();
  });
}
byId("choose").onclick = () => run(async () => {
  const path = await backend().ChooseFile();
  if (path) chooseFile(path);
});
byId("clear").onclick = () => chooseFile("");
byId("cancel-send").onclick = () => run(() => backend().Cancel(selected, "send"));
byId("cancel-receive").onclick = () => run(async () => {
  const room = selected;
  pauses.set(room, {state:"pending", since:Date.now()});
  updatePause();
  try {
    await backend().Cancel(room, "receive");
  } catch (error) {
    pauses.delete(room);
    if (room === selected) updatePause();
    throw error;
  }
});

function updatePause() {
  const state = pauses.get(selected)?.state;
  byId("cancel-receive").hidden = byId("leave").hidden || !!state;
  byId("pause-state").textContent = state === "pending" ? "Завершаем текущий запрос…" :
    state === "paused" ? "Получение приостановлено" : "";
  updateProgress();
}

const queueLifetime = 10 * 60 * 1000;
const retention = 24 * 60 * 60 * 1000;
const active = new Set(["encrypt", "send", "receive", "decrypt"]);
const finished = new Set(["sent", "complete", "stopped", "cancelled", "failed"]);
const labels = {
  encrypt: "Шифрование", send: "Отправка", receive: "Получение", decrypt: "Расшифрование",
  waiting: "Ожидаем новые фрагменты", paused: "Получение приостановлено",
  pending: "Завершаем текущий запрос…", sent: "Файл отправлен", complete: "Файл получен",
  stopped: "Отправка отменена", cancelled: "Собеседник отменил отправку файла.",
  failed: "Не удалось обработать файл", offline: "Соединение прервано. Получение файла остановлено.",
  expired: "Возможно, срок хранения истёк. Попросите собеседника отправить файл повторно."
};

function transferKey(p) {
  return JSON.stringify([p.Room, p.Direction, p.ID]);
}

function transferState(p, now) {
  if (finished.has(p.Stage) || p.Direction === "out") return p.Stage;
  const pause = pauses.get(p.Room);
  if (pause) return pause.state;
  if (now - p.Updated >= queueLifetime) return "expired";
  if (p.Stage === "offline") return "offline";
  return now - p.Updated >= 20000 ? "waiting" : p.Stage;
}

function updateProgress(now = Date.now()) {
  const list = byId("transfers");
  const rows = [];
  const meters = {
    encrypt: {done: 0, total: 0}, send: {done: 0, total: 0},
    receive: {done: 0, total: 0}, decrypt: {done: 0, total: 0}
  };
  for (const [key, p] of progress) {
    const age = now - p.Updated;
    if (age >= retention || (finished.has(p.Stage) && age >= (p.Error ? 15000 : 6000))) {
      progress.delete(key);
      continue;
    }
    if (p.Room !== selected) continue;
    const state = transferState(p, now);
    if (active.has(state)) {
      if (p.Direction === "out") {
        meters.encrypt.total += p.Total;
        meters.send.total += p.Total;
        meters.encrypt.done += p.Done + (state === "send" ? 1 : 0);
        meters.send.done += p.Done;
      } else {
        meters.receive.total += p.Total;
        meters.decrypt.total += p.Total;
        meters.receive.done += p.Done;
        meters.decrypt.done += p.decrypted;
      }
      continue;
    }
    const row = document.createElement("div");
    row.className = "transfer";
    row.dataset.state = state;
    const name = document.createElement("strong");
    name.textContent = p.Name || (p.Direction === "out" ? "Отправка" : "Получение");
    name.title = name.textContent;
    const label = document.createElement("span");
    label.textContent = p.Error || labels[state];
    row.append(name, label);
    rows.push(row);
  }
  list.replaceChildren(...rows);
  for (const [stage, counts] of Object.entries(meters)) {
    const meter = byId(stage);
    meter.parentElement.hidden = !counts.total;
    meter.max = counts.total || 1;
    meter.value = counts.done;
  }
  list.closest(".progress-list").hidden = !rows.length && !meters.send.total && !meters.receive.total;
  byId("cancel-send").hidden = !meters.send.total;
}

function recordProgress(value) {
  if (!user) return;
  if (value.Stage === "paused") {
    const pause = pauses.get(value.Room);
    if (pause) pause.state = "paused";
    if (value.Room === selected) updatePause();
    return;
  }
  if (!value.ID) {
    if (value.Room === selected && value.Error) reportError(value.Error, value.Stage === "receive");
    return;
  }
  if (sessions.has(value.Room) && value.Session !== sessions.get(value.Room)) return;
  const key = transferKey(value);
  const old = progress.get(key);
  if (old && finished.has(old.Stage)) return;
  if (value.Stage === "duplicate") {
    progress.delete(key);
  } else {
    const p = { ...value, Name: value.Name || old?.Name, Updated: value.Updated || Date.now() };
    if (p.Direction === "in") {
      p.decrypted = value.Updated ? value.Done : (old?.decrypted ?? old?.Done ?? 0);
    }
    if (p.Stage === "failed" && p.Direction === "in") {
      p.Error = /context canceled/i.test(value.Error) ? "" : labels.failed;
    }
    if (!p.Name && (p.Stage === "complete" || p.Stage === "sent")) progress.delete(key);
    else progress.set(key, p);
  }
  if (value.Room !== selected) return;
  if (value.Direction === "in" && statusSource === selected) show("");
  updateProgress();
  if (value.Stage === "complete") loadMessages(value.Room).catch(error => reportError(error));
}

window.runtime.EventsOn("progress", recordProgress);
setInterval(() => {
  if (!user) return;
  updateProgress();
  const session = generation;
  refresh().catch(error => {
    if (user && session === generation) reportError(error, false, true);
  });
}, 2500);