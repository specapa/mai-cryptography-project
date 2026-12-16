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
let generation = 0;

function show(text, error = false) {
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

function authValues() {
  const form = byId("auth").elements;
  return [form.address.value, form.login.value, form.password.value];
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
  await backend().Register(...authValues());
  show("Пользователь зарегистрирован. Выполните вход.");
});
byId("logout").onclick = () => run(async () => {
  await backend().Logout();
  user = "";
  generation++;
  selected = 0;
  progress.clear();
  chooseFile("");
  byId("auth").hidden = false;
  byId("workspace").hidden = true;
  byId("logout").hidden = true;
  byId("chat-panel").hidden = true;
  byId("account").textContent = "";
  byId("messages").replaceChildren();
  rendered = "";
});

function renderContacts(contacts) {
  const list = byId("contacts");
  const peers = byId("create").elements.peer;
  const previous = peers.value;
  list.replaceChildren();
  peers.replaceChildren();
  for (const contact of contacts) {
    const item = document.createElement("li");
    const name = document.createElement("span");
    name.textContent = contact.Login + (contact.State === "outgoing" ? " · запрос отправлен" : "");
    item.append(name);
    const actions = document.createElement("div");
    actions.className = "row";
    const choices = { incoming: [["Принять", "accept"], ["Отклонить", "reject"]], accepted: [["Удалить", "remove"]] };
    for (const [label, action] of choices[contact.State] || []) {
      actions.append(button(label, async () => {
        await backend().Contact(contact.Login, action);
        await refresh();
      }));
    }
    item.append(actions);
    list.append(item);
    if (contact.State === "accepted") peers.add(new Option(contact.Login, contact.Login));
  }
  if ([...peers.options].some(option => option.value === previous)) peers.value = previous;
  byId("create").querySelector("button").disabled = peers.options.length === 0;
}

function selectRoom(id) {
  selected = id;
  rendered = "";
  chooseFile("");
  updateProgress();
  return refresh();
}

async function refresh() {
  const currentGeneration = generation;
  const [contacts, rooms] = await Promise.all([backend().Contacts(), backend().Rooms()]);
  if (currentGeneration !== generation || !user) return;
  renderContacts(contacts || []);
  byId("rooms").replaceChildren();
  for (const room of rooms || []) {
    const item = document.createElement("li");
    const select = button(room.Peer + " · " + room.Options.Algorithm + " · " + room.ID, () => selectRoom(room.ID));
    if (room.ID === selected) select.classList.add("active");
    item.append(select);
    byId("rooms").append(item);
  }
  const room = (rooms || []).find(room => room.ID === selected);
  byId("chat-panel").hidden = !room;
  if (!room) return;
  byId("peer").textContent = room.Peer + " · чат " + room.ID;
  const options = room.Options;
  byId("state").textContent = [
    options.Algorithm, modeNames[options.Mode], paddingNames[options.Padding],
    !room.Connected ? "Вы отключены" : room.PeerConnected ? "Оба подключены" : "Ожидаем собеседника"
  ].join(" · ");
  byId("join").textContent = room.Connected ? "Возобновить получение" : "Подключиться";
  byId("leave").disabled = !room.Connected;
  byId("leave-both").disabled = !room.Connected && !room.PeerConnected;
  byId("submit-message").disabled = !room.Connected || !room.PeerConnected;
  await history(room.ID, currentGeneration);
}

async function history(room, currentGeneration = generation) {
  const messages = await backend().History(room) || [];
  if (room !== selected || currentGeneration !== generation) return;
  const signature = room + "/" + messages.map(message => message.ID).join("/");
  if (signature === rendered) return;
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
  list.scrollTop = list.scrollHeight;
}

function chooseFile(path) {
  file = path;
  byId("file-name").textContent = path.split(/[\\/]/).pop();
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
    await selectRoom(room.ID);
  });
};
byId("message-form").onsubmit = event => {
  event.preventDefault();
  run(async () => {
    const room = selected;
    await backend().Send(room, event.target.elements.text.value, file);
    if (selected === room) {
      event.target.reset();
      chooseFile("");
    }
    await history(room);
  });
};
byId("join").onclick = () => run(async () => { await backend().Join(selected); await refresh(); });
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
  await backend().Cancel(selected, "receive");
  show("Получение приостановлено");
});

function updateProgress() {
  const values = progress.get(selected) || {};
  for (const stage of stages) {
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
