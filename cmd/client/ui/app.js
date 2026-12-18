const byId = id => document.getElementById(id);
const backend = () => window.go.main.App;
const stages = ["encrypt", "send", "receive", "decrypt"];
const modeNames = ["ECB", "CBC", "PCBC", "CFB", "OFB", "CTR", "Random Delta"];
const paddingNames = ["Zeros", "ANSI X.923", "PKCS7", "ISO 10126"];
const progress = new Map();
let user = "";
let selected = 0;
let file = "";
let rendered = "";
const drafts = new Map();
let generation = 0;

function show(text, error = false) {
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
    show(String(error), true);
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
  generation++;
  selected = 0;
  progress.clear();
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
  rendered = "";
});

let directoryKey = "";
let contactsOpen = false;
let following = true;
let historyRequest = 0;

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
    rendered = "";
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
  renderDirectory(contacts || [], rooms || []);
  const room = (rooms || []).find(room => room.ID === selected);
  byId("chat-panel").hidden = !room;
  byId("empty").hidden = !!room;
  if (!room) {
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
  byId("leave-both").disabled = !room.Connected && !room.PeerConnected;
  byId("submit-message").disabled = !room.Connected || !room.PeerConnected;
  await history(room.ID, currentGeneration);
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
// Images arrive asynchronously and the viewport can change during transfers.
const observer = new ResizeObserver(() => {
  if (following) toBottom();
});
observer.observe(scrollBox);
observer.observe(byId("messages"));

async function history(room, currentGeneration = generation) {
  const request = ++historyRequest;
  const messages = await backend().History(room) || [];
  if (request !== historyRequest || room !== selected || currentGeneration !== generation) return;
  const signature = room + "/" + messages.map(message => message.ID).join("/");
  if (signature === rendered) return;
  const stick = !rendered || following;
  const top = scrollBox.scrollTop;
  rendered = signature;
  const list = byId("messages");
  list.replaceChildren();
  for (const message of messages) {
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
    list.append(item);
  }
  if (stick) toBottom();
  else scrollBox.scrollTop = top;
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
    try {
      await backend().Send(room, text, file);
    } finally {
      clearProgress(room, "encrypt", "send");
    }
    if (drafts.get(room) === text) drafts.delete(room);
    if (selected === room) {
      if (event.target.elements.text.value === text) event.target.reset();
      chooseFile("");
      await history(room);
    }
  });
};
document.addEventListener("click", event => {
  if (!event.target.closest("summary")) byId("actions").open = false;
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape") byId("actions").open = false;
});
byId("resume").onclick = byId("join").onclick = () => run(async () => { await backend().Join(selected); await refresh(); });
for (const [id, action] of [["leave", "self"], ["leave-both", "both"], ["close", "close"]]) {
  byId(id).onclick = () => run(async () => {
    if (action === "close" && !window.confirm("Закрыть чат для обоих участников?")) return;
    await backend().Leave(selected, action);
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
  await backend().Cancel(room, "receive");
  clearProgress(room, "receive", "decrypt");
  show("Получение приостановлено");
});

function clearProgress(room, ...names) {
  const values = progress.get(room);
  if (!values) return;
  for (const name of names) delete values[name];
  if (room === selected) updateProgress();
}

function updateProgress() {
  const values = progress.get(selected) || {};
  const busy = stage => values[stage] && !values[stage].Error && values[stage].Done < values[stage].Total;
  document.querySelector(".progress-list").hidden = !stages.some(busy);
  byId("cancel-send").hidden = !busy("encrypt") && !busy("send");
  for (const stage of stages) {
    byId(stage).parentElement.hidden = !busy(stage);
    byId(stage).max = values[stage]?.Total || 1;
    byId(stage).value = values[stage]?.Done || 0;
  }
}

window.runtime.EventsOn("progress", value => {
  if (!user) return;
  const values = progress.get(value.Room) || {};
  values[value.Stage] = value;
  progress.set(value.Room, values);
  if (value.Room !== selected) return;
  updateProgress();
  if (value.Error) show(value.Error, true);
  if (value.Stage === "decrypt" && value.Done === value.Total) history(value.Room).catch(error => show(String(error), true));
});
setInterval(() => {
  if (user) refresh().catch(error => show(String(error), true));
}, 2500);