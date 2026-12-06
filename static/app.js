(() => {
  "use strict";

  const chat = document.getElementById("chat");
  const composer = document.getElementById("composer");
  const input = document.getElementById("message");
  const sendBtn = document.getElementById("send-btn");
  const resetBtn = document.getElementById("reset-btn");
  const quickButtons = document.getElementById("quick-buttons");
  const statusBox = document.querySelector(".status");
  const statusText = document.getElementById("status-text");
  const healthMeta = document.getElementById("health-meta");

  const SEVERITY_CLASS = {
    "низький": "sev-low",
    "середній": "sev-medium",
    "високий": "sev-high",
    "критичний": "sev-critical",
  };

  const CONTEXT_LABELS = {
    confirm: "підтвердження попереднього висновку",
    next_steps: "план дій для попереднього наміру",
    explain: "пояснення попереднього висновку",
    thanks: "завершення діалогу",
    more: "деталізація попереднього наміру",
    ticket_link: "пов'язано з попереднім інцидентом",
  };

  const QUICK_EXAMPLES = [
    {
      label: "Фішинг",
      text:
        "Отримав підозрілий лист від bank-support@example.com із посиланням " +
        "http://secure-login.example.com — просять ввести пароль",
    },
    {
      label: "Шкідливе ПЗ",
      text:
        "На сервері SRV-DB01 знайшли файл з хешем 44d88612fea8a8f36de82e1278abb02f, " +
        "схоже на троян",
    },
    {
      label: "Брутфорс",
      text: "У логах 500 failed login на SSH порт 22 з IP 185.220.101.7 за 10 хвилин",
    },
    {
      label: "Злам акаунта",
      text:
        "Користувач помітив вхід у пошту з невідомого пристрою о 03:15, " +
        "можливо акаунт зламано",
    },
    {
      label: "Мережа",
      text:
        "З мережі йде підозрілий трафік до домену cdn-update.xyz на порт 4444 " +
        "через HTTPS",
    },
    {
      label: "Витік даних",
      text: "Можливий витік персональних даних клієнтів, база з'явилася на форумі",
    },
  ];

  const state = {
    sessionId: loadSessionId(),
    turns: 0,
    confidences: [],
    critical: 0,
    busy: false,
  };

  // ------------------------------------------------------------- utilities
  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function makeId() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
      return window.crypto.randomUUID();
    }
    return "sess-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 10);
  }

  function loadSessionId() {
    try {
      let value = sessionStorage.getItem("soc_session_id");
      if (!value) {
        value = makeId();
        sessionStorage.setItem("soc_session_id", value);
      }
      return value;
    } catch (error) {
      return makeId();
    }
  }

  function saveSessionId(value) {
    try {
      sessionStorage.setItem("soc_session_id", value);
    } catch (error) {
      /* sessionStorage може бути недоступним — це не критично */
    }
  }

  function severityClass(level) {
    return SEVERITY_CLASS[level] || "sev-low";
  }

  function formatTime(timestamp) {
    const date = timestamp ? new Date(timestamp) : new Date();
    if (Number.isNaN(date.getTime())) return "";
    return date.toLocaleTimeString("uk-UA", { hour: "2-digit", minute: "2-digit" });
  }

  function scrollToBottom() {
    chat.scrollTo({ top: chat.scrollHeight, behavior: "smooth" });
  }

  function autosize() {
    input.style.height = "auto";
    input.style.height = Math.min(input.scrollHeight, 150) + "px";
  }

  // --------------------------------------------------------------- messages
  function addMessage(role, payload) {
    const isBot = role === "bot" || role === "error";
    const wrapper = element("article", "message " + (isBot ? "bot" : "user"));
    if (role === "error") wrapper.classList.add("error");

    const avatar = element("div", "avatar", isBot ? "AI" : "ВИ");
    const bubble = element("div", "bubble");
    const meta = element("div", "meta-line");
    meta.append(element("span", "", isBot ? "SOC-бот" : "Аналітик"));
    meta.append(element("span", "", formatTime(payload.timestamp)));
    bubble.append(meta);

    if (payload.welcome) {
      bubble.append(buildWelcome());
    } else {
      bubble.append(element("div", "bubble-text", payload.reply || ""));
      if (isBot && payload.intent) {
        bubble.append(buildAnalysisDetails(payload));
      }
    }

    wrapper.append(avatar, bubble);
    chat.append(wrapper);
    scrollToBottom();
    return wrapper;
  }

  function buildWelcome() {
    const box = element("div", "welcome");
    box.append(element("h3", "", "Вітаю! Я SOC-бот для аналізу інцидентів"));
    box.append(
      element(
        "p",
        "",
        "Опишіть подію природною мовою — я визначу намір, виділю індикатори " +
          "(IP, домен, URL, хеш, CVE, порт тощо), оціню критичність і запропоную план дій."
      )
    );
    const list = element("ul");
    ["Класифікація 9 намірів через TF-IDF + косинусну подібність",
      "11 типів сутностей за допомогою регулярних виразів",
      "Пам'ять діалогу: «так», «це точно?», «що робити далі»",
      "Створення інцидент-тікета з пріоритетом"].forEach((text) => {
      list.append(element("li", "", text));
    });
    box.append(list);

    const chips = element("div", "chips");
    chips.append(element("span", "chip chip-intent", "9 намірів"));
    chips.append(element("span", "chip chip-conf", "11 типів сутностей"));
    chips.append(element("span", "chip chip-context", "DialogMemory · 5 реплік"));
    box.append(chips);
    return box;
  }

  function buildAnalysisDetails(payload) {
    const fragment = document.createDocumentFragment();
    const chips = element("div", "chips");
    chips.append(element("span", "chip chip-intent", "Намір: " + payload.intent_label));
    chips.append(
      element("span", "chip chip-conf", Math.round(payload.confidence * 100) + "% впевненість")
    );
    chips.append(
      element(
        "span",
        "chip chip-sev " + severityClass(payload.severity.level),
        "Критичність: " + payload.severity.level
      )
    );
    if (payload.context && payload.context.used) {
      const label = CONTEXT_LABELS[payload.context.kind] || "використано контекст";
      chips.append(element("span", "chip chip-context", "Контекст: " + label));
    }
    fragment.append(chips);

    const details = element("details", "details");
    details.append(element("summary", "", "Деталі аналізу"));
    const body = element("div", "details-body");

    if (Array.isArray(payload.top_intents) && payload.top_intents.length) {
      const block = element("div", "detail-block");
      block.append(element("h4", "", "Топ-3 наміри"));
      const list = element("ol", "detail-list");
      payload.top_intents.slice(0, 3).forEach((item) => {
        list.append(
          element("li", "", item.label + " — " + Math.round(item.confidence * 100) + "%")
        );
      });
      block.append(list);
      body.append(block);
    }

    const entitiesBlock = element("div", "detail-block");
    entitiesBlock.append(element("h4", "", "Виявлені сутності"));
    const entityChips = element("div", "entity-chips");
    if (payload.entities_list && payload.entities_list.length) {
      payload.entities_list.forEach((entity) => {
        entityChips.append(buildEntityChip(entity));
      });
    } else {
      entityChips.append(element("span", "explain-text", "Індикаторів не виявлено"));
    }
    entitiesBlock.append(entityChips);
    body.append(entitiesBlock);

    if (Array.isArray(payload.recommendations) && payload.recommendations.length) {
      const block = element("div", "detail-block");
      block.append(element("h4", "", "Рекомендації"));
      const list = element("ol", "detail-list");
      payload.recommendations.forEach((item) => list.append(element("li", "", item)));
      block.append(list);
      body.append(block);
    }

    if (payload.explanation) {
      const block = element("div", "detail-block");
      block.append(element("h4", "", "Чому такий висновок"));
      block.append(element("p", "explain-text", payload.explanation));
      body.append(block);
    }

    if (payload.ticket) {
      const line = element("div", "ticket-line");
      line.append(element("span", "", "Тікет:"));
      line.append(element("strong", "", payload.ticket.id));
      line.append(
        element(
          "span",
          "",
          "· " + payload.ticket.priority + " · " + payload.ticket.severity + " · " + payload.ticket.status
        )
      );
      body.append(line);
    }

    details.append(body);
    fragment.append(details);
    return fragment;
  }

  function buildEntityChip(entity) {
    const chip = element("span", "entity");
    chip.append(element("b", "", entity.label || entity.type));
    chip.append(element("span", "", entity.value));
    return chip;
  }

  // ---------------------------------------------------------------- sidebar
  function updateAnalysis(payload) {
    document.getElementById("analysis-empty").hidden = true;
    document.getElementById("analysis").hidden = false;
    document.getElementById("turn-badge").textContent = "крок " + payload.dialog.turn;

    document.getElementById("analysis-intent").textContent = payload.intent_label;
    document.getElementById("analysis-conf").textContent =
      Math.round(payload.confidence * 100) + "%";
    document.getElementById("confidence-bar").style.width =
      Math.max(2, Math.round(payload.confidence * 100)) + "%";

    const severity = document.getElementById("analysis-severity");
    severity.className = "severity " + severityClass(payload.severity.level);
    severity.textContent = payload.severity.level + " · " + payload.severity.score + "/4";

    const entities = payload.entities_list || [];
    document.getElementById("entity-count").textContent = String(entities.length);
    const chips = document.getElementById("entity-chips");
    chips.replaceChildren();
    entities.slice(0, 14).forEach((entity) => chips.append(buildEntityChip(entity)));
    if (!entities.length) {
      chips.append(element("span", "explain-text", "не виявлено"));
    }

    const contextNote = document.getElementById("context-note");
    if (payload.context && payload.context.used) {
      const label = CONTEXT_LABELS[payload.context.kind] || "використано контекст";
      const related = payload.context.previous_intent_label || payload.intent_label;
      contextNote.hidden = false;
      contextNote.textContent =
        "Контекст: " + label + ". Пов'язано з наміром «" + related + "».";
    } else {
      contextNote.hidden = true;
      contextNote.textContent = "";
    }

    const topList = document.getElementById("top-intents");
    topList.replaceChildren();
    (payload.top_intents || []).slice(0, 3).forEach((item) => {
      const row = element("li");
      row.append(element("span", "", item.label));
      row.append(element("span", "val", Math.round(item.confidence * 100) + "%"));
      const bar = element("div", "bar");
      const fill = element("i");
      fill.style.width = Math.max(2, Math.round(item.confidence * 100)) + "%";
      bar.append(fill);
      row.append(bar);
      topList.append(row);
    });

    const ticketBox = document.getElementById("ticket-box");
    if (payload.ticket) {
      ticketBox.hidden = false;
      document.getElementById("ticket-id").textContent = payload.ticket.id;
      document.getElementById("ticket-meta").textContent =
        "Пріоритет " + payload.ticket.priority + " · " + payload.ticket.status + " · " +
        payload.ticket.severity;
    } else {
      ticketBox.hidden = true;
    }
  }

  function updateStats(payload) {
    state.turns += 1;
    if (typeof payload.confidence === "number") {
      state.confidences.push(payload.confidence);
    }
    if (payload.severity && payload.severity.score === 4) {
      state.critical += 1;
    }
    document.getElementById("stat-turns").textContent = String(state.turns);
    const average = state.confidences.length
      ? Math.round((state.confidences.reduce((a, b) => a + b, 0) / state.confidences.length) * 100)
      : null;
    document.getElementById("stat-avg").textContent = average === null ? "—" : average + "%";
    document.getElementById("stat-critical").textContent = String(state.critical);
  }

  // -------------------------------------------------------------- transport
  function showTyping() {
    const wrapper = element("article", "message bot typing");
    wrapper.append(element("div", "avatar", "AI"));
    const bubble = element("div", "bubble");
    const dots = element("div", "dots");
    dots.append(element("span"), element("span"), element("span"));
    bubble.append(dots);
    wrapper.append(bubble);
    chat.append(wrapper);
    scrollToBottom();
    return wrapper;
  }

  async function sendMessage(rawText) {
    const text = (rawText !== undefined ? rawText : input.value).trim();
    if (!text || state.busy) return;

    state.busy = true;
    sendBtn.disabled = true;
    input.value = "";
    autosize();

    addMessage("user", { reply: text, timestamp: new Date().toISOString() });
    const typing = showTyping();

    try {
      const response = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: text, session_id: state.sessionId }),
      });
      const data = await response.json().catch(() => null);
      if (!response.ok) {
        const detail = data && data.error ? data.error : "HTTP " + response.status;
        throw new Error(detail);
      }
      typing.remove();
      addMessage("bot", data);
      updateAnalysis(data);
      updateStats(data);
      setStatus(true);
    } catch (error) {
      typing.remove();
      addMessage("error", {
        reply:
          "Не вдалося отримати відповідь: " +
          error.message +
          ". Перевірте, чи запущено app.py на порту 8080.",
        timestamp: new Date().toISOString(),
      });
      setStatus(false);
    } finally {
      state.busy = false;
      sendBtn.disabled = false;
      input.focus();
    }
  }

  // ----------------------------------------------------------------- status
  function setStatus(online) {
    statusBox.classList.toggle("online", online);
    statusBox.classList.toggle("offline", !online);
    statusText.textContent = online ? "онлайн" : "офлайн";
  }

  async function checkHealth() {
    try {
      const response = await fetch("/api/health", { cache: "no-store" });
      if (!response.ok) throw new Error("HTTP " + response.status);
      const data = await response.json();
      setStatus(true);
      const count = data.classifier ? data.classifier.examples : 0;
      const intents = data.classifier ? data.classifier.intents : 9;
      healthMeta.textContent = intents + " намірів · " + count + " прикладів · v" + data.version;
    } catch (error) {
      setStatus(false);
      healthMeta.textContent = "сервер недоступний";
    }
  }

  // ------------------------------------------------------------------- init
  function buildQuickButtons() {
    QUICK_EXAMPLES.forEach((item) => {
      const button = element("button", "quick-btn", item.label);
      button.type = "button";
      button.title = item.text;
      button.addEventListener("click", () => sendMessage(item.text));
      quickButtons.append(button);
    });
  }

  function addWelcome() {
    addMessage("bot", { welcome: true, timestamp: new Date().toISOString() });
  }

  function resetDialog() {
    state.sessionId = makeId();
    saveSessionId(state.sessionId);
    state.turns = 0;
    state.confidences = [];
    state.critical = 0;
    chat.replaceChildren();
    document.getElementById("analysis").hidden = true;
    document.getElementById("analysis-empty").hidden = false;
    document.getElementById("turn-badge").textContent = "очікування";
    document.getElementById("stat-turns").textContent = "0";
    document.getElementById("stat-avg").textContent = "—";
    document.getElementById("stat-critical").textContent = "0";
    addWelcome();
    input.focus();
  }

  composer.addEventListener("submit", (event) => {
    event.preventDefault();
    sendMessage();
  });

  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      composer.requestSubmit();
    }
  });

  input.addEventListener("input", autosize);
  resetBtn.addEventListener("click", resetDialog);

  buildQuickButtons();
  addWelcome();
  checkHealth();
  window.setInterval(checkHealth, 30000);
  input.focus();
})();
