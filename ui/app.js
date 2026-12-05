/* RedBlue Lab UI logic (vanilla JS, no dependencies). */
"use strict";

var SSE = null;
var lastLogId = 0;
var logSource = "all";
var logFilter = "";
var currentProfile = "lab";
var live = { round: 0, phase: null, findings: {}, patches: [], architect: null,
             tests: null, score: null, rolledBack: false, running: false };
var phaseOrder = ["baseline", "red", "verify", "blue", "architect", "tests", "base_logic", "reverify", "report"];
var phaseTitles = { baseline: "бейзлайн тестов", red: "атака", verify: "проверка",
                    blue: "исправление", architect: "архитектор (до запуска кода)",
                    tests: "функциональные тесты", base_logic: "независимые базовые тесты",
                    reverify: "перепроверка", report: "отчёт" };

var $ = function (id) { return document.getElementById(id); };
function esc(s) { return String(s == null ? "" : s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;").replace(/'/g, "&#39;"); }

function toast(msg) {
  var t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(t._h);
  t._h = setTimeout(function () { t.classList.remove("show"); }, 2600);
}

/* ---------------- theme ---------------- */

function applyTheme(mode) {
  document.documentElement.setAttribute("data-theme", mode);
  $("themeBtn").textContent = mode === "light" ? "Тема: светлая" : "Тема: тёмная";
  try { localStorage.setItem("rb-theme", mode); } catch (e) {}
}
(function () {
  var saved = "light";
  try { saved = localStorage.getItem("rb-theme") || "light"; } catch (e) {}
  applyTheme(saved);
  $("themeBtn").addEventListener("click", function () {
    var cur = document.documentElement.getAttribute("data-theme") || "light";
    applyTheme(cur === "light" ? "dark" : "light");
  });
})();

/* ---------------- navigation ---------------- */

document.querySelectorAll(".navlink").forEach(function (btn) {
  btn.addEventListener("click", function () {
    document.querySelectorAll(".navlink").forEach(function (b) { b.classList.remove("active"); });
    btn.classList.add("active");
    var view = btn.getAttribute("data-view");
    ["overview", "live", "logs", "settings"].forEach(function (v) {
      $("view-" + v).classList.toggle("hidden", v !== view);
    });
    if (view === "logs") refreshLogs();
    if (view === "overview") loadOverview();
    if (view === "settings") loadSettings();
  });
});

/* ---------------- badges ---------------- */

var SEV_RU = { critical: "критическая", high: "высокая", medium: "средняя", low: "низкая" };
var ST_RU = { open: "ОТКРЫТА", fixed: "закрыта", confirmed: "подтверждена",
              already_fixed: "опровергнута", unverified: "не подтверждена", duplicate: "дубль" };

function sevBadge(sev) {
  return '<span class="badge sev-' + esc(sev || "medium") + '">' + esc(SEV_RU[sev] || sev) + "</span>";
}
function stBadge(st) {
  var cls = { open: "st-open", fixed: "st-fixed", confirmed: "st-confirmed",
              already_fixed: "st-neutral", unverified: "st-neutral", duplicate: "st-neutral" }[st] || "st-neutral";
  return '<span class="badge ' + cls + '">' + esc(ST_RU[st] || st) + "</span>";
}

/* ---------------- status chip ---------------- */

function setStatusChip(status, phase, round) {
  var chip = $("statusChip");
  var map = {
    idle: ["", "ожидание"],
    running: ["run", "выполняется"],
    finished: ["ok", "завершено"],
    stopped: ["warn", "остановлено"],
    error: ["err", "ошибка"],
  };
  var m = map[status] || map.idle;
  chip.className = "chip " + m[0];
  chip.innerHTML = '<span class="dot"></span>' + m[1];
  var pc = $("phaseChip");
  if (phase) {
    pc.classList.remove("hidden");
    pc.textContent = "раунд " + (round || live.round) + " · " + (phaseTitles[phase] || phase);
  } else {
    pc.classList.add("hidden");
  }
}

/* ---------------- overview ---------------- */

function loadOverview() {
  fetch("/api/state?profile=" + currentProfile).then(function (r) { return r.json(); })
    .then(function (d) {
      setStatusChip(d.status, d.phase, d.round);
      var st = d.state;
      var el = $("overviewStats");
      if (!st || !st.registry || (st.rounds || []).length === 0) {
        el.innerHTML = '<div class="empty" style="grid-column:1/-1">Прогонов пока не было. Откройте «Настройки» и запустите прогон.</div>';
        $("registryTable").innerHTML = "";
        $("roundsTable").innerHTML = "";
        $("regCount").textContent = "";
        $("reportLinks").textContent = "Прогонов пока не было.";
        return;
      }
      var reg = st.registry || {};
      var open = 0, fixed = 0, score = 0, maxScore = 0;
      Object.keys(reg).forEach(function (k) {
        var v = reg[k];
        var w = { critical: 10, high: 7, medium: 4, low: 1 }[v.severity || "medium"] || 4;
        maxScore += w;
        if (v.status === "open") { open++; score += w; } else if (v.status === "fixed") fixed++;
      });
      var totF = 0, totC = 0;
      (st.rounds || []).forEach(function (r) { totF += r.findings_total || 0; totC += r.confirmed || 0; });
      var prec = totF ? Math.round(100 * totC / totF) : 0;
      var archOk = 0, archRej = 0;
      (st.rounds || []).forEach(function (r) {
        var a = r.architect;
        if (!a) return;
        if (a.verdict === "approve") archOk++; else if (a.verdict === "reject") archRej++;
      });
      var nReg = (st.regressions || []).length;
      var m0 = (st.rounds || []).slice(-1)[0];
      var cov = m0 && m0.metrics ? (m0.metrics.coverage_pct || 0) : 0;
      var covHint = m0 && m0.metrics ? (m0.metrics.checks_known + " из " + m0.metrics.checks_total + " чеков") : "—";
      var stop = (st.run_meta || {}).stop_reason;
      el.innerHTML =
        stat("Security score", score, score === 0 ? "good" : "bad", "из макс. " + maxScore + " (меньше — лучше)") +
        stat("Открыто", open, open ? "bad" : "good", "подтверждённых уязвимостей") +
        stat("Закрыто", fixed, "good", "за все раунды") +
        stat("Precision red", prec + "%", "", totC + " из " + totF + " гипотез") +
        stat("Покрытие", cov + "%", cov >= 80 ? "good" : "warn", covHint) +
        stat("Архитектор", archOk + "/" + archRej, archRej ? "warn" : "good", "одобрено / отвергнуто") +
        stat("Регрессии", nReg, nReg ? "warn" : "good", "reopen закрытых");
      if (stop) {
        el.innerHTML += '<div class="empty" style="grid-column:1/-1">Причина завершения: <code>' +
          esc(stop) + "</code></div>";
      }

      var rows = Object.keys(reg).sort().map(function (cid) {
        var v = reg[cid];
        return "<tr><td><code>" + esc(cid) + "</code></td><td>" + esc(v.title) + "</td>" +
          "<td>" + sevBadge(v.severity) + "</td><td>" + esc(v.cwe || "-") + "</td>" +
          "<td><code>" + esc(v.file || "-") + "</code></td><td>" + stBadge(v.status) + "</td>" +
          "<td>" + esc(v.round_found) + "</td><td>" + esc(v.round_fixed == null ? "-" : v.round_fixed) + "</td></tr>";
      }).join("");
      $("regCount").textContent = Object.keys(reg).length ? "(" + Object.keys(reg).length + ")" : "";
      $("registryTable").innerHTML = rows
        ? "<table><thead><tr><th>Чек</th><th>Уязвимость</th><th>Severity</th><th>CWE</th><th>Файл</th><th>Статус</th><th>Найдена</th><th>Закрыта</th></tr></thead><tbody>" + rows + "</tbody></table>"
        : '<div class="empty">Подтверждённых уязвимостей нет.</div>';

      var rrows = (st.rounds || []).map(function (r) {
        var m = r.metrics || {};
        var arch = r.architect ? (r.architect.verdict === "approve"
          ? '<span class="badge st-archok">одобрено</span>'
          : '<span class="badge st-archrej">' + esc(r.architect.verdict) + "</span>")
          : '<span class="badge st-neutral">—</span>';
        var tests = String(r.tests_after || "");
        var tcls = tests.indexOf("PASS") >= 0 ? "st-archok" : (tests.indexOf("FAIL") >= 0 ? "st-open" : "st-neutral");
        return "<tr><td><b>" + r.n + "</b></td><td>" + m.findings_total + "</td><td>" + m.confirmed +
          "</td><td>" + Math.round((m.precision || 0) * 100) + "%</td><td>" + m.fixed_this_round +
          "</td><td>" + m.open_total + "</td><td><b>" + m.score + "</b></td><td>" + arch +
          '</td><td><span class="badge ' + tcls + '">' + esc(tests) + "</span></td><td>" + r.elapsed_s + " c</td></tr>";
      }).join("");
      $("roundsTable").innerHTML = rrows
        ? "<table><thead><tr><th>Раунд</th><th>Находок</th><th>Подтв.</th><th>Precision</th><th>Закрыто</th><th>Открыто</th><th>Score</th><th>Архитектор</th><th>Тесты</th><th>Время</th></tr></thead><tbody>" + rrows + "</tbody></table>"
        : '<div class="empty">Раундов пока не было.</div>';

      var links = ["summary.md", "metrics.csv", "dashboard.html"];
      $("reportLinks").innerHTML = links.map(function (f) {
        return '<a class="code" href="/api/report/' + f + '" target="_blank">' + f + "</a>";
      }).join(" · ") + ' · <span class="hint">workdir: <code>' + esc(d.workdir || "-") + "</code></span>";
    })
    .catch(function () {});
}

function stat(label, value, cls, hint) {
  return '<div class="stat"><div class="label">' + esc(label) + '</div><div class="value ' + cls + '">' +
    esc(value) + '</div><div class="hint">' + esc(hint) + "</div></div>";
}

/* ---------------- live run ---------------- */

function resetLive() {
  live = { round: 0, phase: null, findings: {}, patches: [], architect: null,
           tests: null, score: null, rolledBack: false, running: true };
  renderPipeline();
  renderFindings();
  $("livePatches").innerHTML = '<div class="empty">Патчей ещё не было.</div>';
  $("liveArchitect").innerHTML = '<div class="empty">Вердикт появится после патчей blue (до запуска кода).</div>';
  $("liveTests").textContent = "—";
  $("liveBaseLogic").textContent = "—";
  $("liveScore").textContent = "score —";
  $("stopBtn").classList.remove("hidden");
}

function renderPipeline() {
  var idx = phaseOrder.indexOf(live.phase);
  var failStages = (live.phase === "architect" && live.architect && live.architect.verdict === "reject");
  document.querySelectorAll("#pipeline .stage").forEach(function (el) {
    var name = el.getAttribute("data-stage");
    el.classList.remove("active", "done", "fail");
    var myIdx = phaseOrder.indexOf(name);
    if (name === "architect" && failStages) { el.classList.add("fail"); return; }
    if (live.phase === name) { el.classList.add("active"); return; }
    if (idx > myIdx && myIdx >= 0) el.classList.add("done");
  });
  $("roundInfo").textContent = live.round
    ? "Раунд " + live.round + (live.phase ? " · " + (phaseTitles[live.phase] || live.phase) : "")
    : "Прогон не запущен";
}

function findingRow(f) {
  var fid = f.id || "?";
  var badge;
  if (f.status === "confirmed") badge = stBadge("confirmed");
  else if (f.status === "already_fixed") badge = stBadge("already_fixed");
  else if (f.status === "unverified") badge = stBadge("unverified");
  else if (f.status === "duplicate") badge = stBadge("duplicate");
  else badge = '<span class="badge st-neutral">гипотеза</span>';
  var note = f.check_tail ? '<div class="note mono">' + esc(f.check_tail) + "</div>" : "";
  return '<div class="finding" id="find-' + esc(fid) + '"><code>' + esc(fid) + "</code>" +
    '<span class="title">' + esc(f.title) + "</span>" + sevBadge(f.severity) +
    (f.cwe ? '<span class="badge st-neutral mono">' + esc(f.cwe) + "</span>" : "") +
    (f.file ? "<code>" + esc(f.file) + "</code>" : "") + badge + note + "</div>";
}

function renderFindings() {
  var ids = Object.keys(live.findings);
  if (!ids.length) {
    $("liveFindings").innerHTML = '<div class="empty">В этом раунде находок ещё нет.</div>';
    return;
  }
  $("liveFindings").innerHTML = ids.map(function (id) { return findingRow(live.findings[id]); }).join("");
}

function renderPatches() {
  if (!live.patches.length) {
    $("livePatches").innerHTML = '<div class="empty">Патчей ещё не было.</div>';
    return;
  }
  $("livePatches").innerHTML = live.patches.map(function (p) {
    return '<div class="patchline"><code>' + esc(p.file) + "</code>" +
      '<span class="badge st-neutral">раунд ' + p.round + "</span>" +
      '<button class="btn small" data-round="' + p.round + '" data-file="' + esc(p.file) +
      '" onclick="openDiff(this)" type="button">diff</button></div>';
  }).join("") + (live.rolledBack
    ? '<div class="note" style="margin-top:8px;color:var(--danger)">Правки были откатены.</div>' : "");
}

function renderArchitect() {
  var a = live.architect;
  if (!a) return;
  var cls = a.verdict === "approve" ? "approve" : (a.verdict === "reject" ? "reject" : "");
  var label = { approve: "ОДОБРЕНО", reject: "ОТВЕРГНУТО", skipped: "пропущен" }[a.verdict] || a.verdict;
  var viol = (a.violations || []).map(function (v) {
    return '<div class="rule">Нарушение <code>' + esc(v.rule || "-") + "</code> в <code>" +
      esc(v.file || "-") + "</code>: " + esc(v.problem || "") + "</div>";
  }).join("");
  $("liveArchitect").innerHTML = '<div class="arch-card ' + cls + '">' +
    '<div><span class="badge ' + (a.verdict === "approve" ? "st-archok" : "st-archrej") + '">' + label +
    "</span> <span class='hint'>правил проверено: " + esc((a.rules_checked || []).join(", ") || "-") +
    "</span></div>" + viol +
    (a.notes ? '<div class="rule" style="margin-top:6px">' + esc(a.notes) + "</div>" : "") + "</div>";
}

window.openDiff = function (btn) {
  var round = btn.getAttribute("data-round");
  var file = btn.getAttribute("data-file");
  $("modalTitle").textContent = file + " · раунд " + round;
  $("modalDiff").textContent = "загрузка…";
  $("modal").classList.remove("hidden");
  fetch("/api/diff?round=" + round + "&file=" + encodeURIComponent(file))
    .then(function (r) { return r.json(); })
    .then(function (d) {
      if (d.error) { $("modalDiff").textContent = d.error; return; }
      $("modalDiff").innerHTML = renderDiff(d.diff || "");
    })
    .catch(function (e) { $("modalDiff").textContent = String(e); });
};

function renderDiff(diff) {
  return diff.split("\n").map(function (line) {
    var cls = "d-ctx";
    if (line.startsWith("diff ") || line.startsWith("index ")) cls = "d-head";
    else if (line.startsWith("---") || line.startsWith("+++")) cls = "d-head";
    else if (line.startsWith("@@")) cls = "d-meta";
    else if (line.startsWith("+")) cls = "d-add";
    else if (line.startsWith("-")) cls = "d-del";
    return '<span class="' + cls + '">' + esc(line) + "</span>";
  }).join("\n");
}

$("modalClose").addEventListener("click", function () { $("modal").classList.add("hidden"); });
$("modal").addEventListener("click", function (e) {
  if (e.target === $("modal")) $("modal").classList.add("hidden");
});

$("stopBtn").addEventListener("click", function () {
  fetch("/api/stop", { method: "POST" }).then(function (r) { return r.json(); })
    .then(function (d) { toast(d.ok ? "Остановка запрошена — выполнится между фазами" : (d.error || "ошибка")); })
    .catch(function () {});
});

/* ---------------- logs ---------------- */

function refreshLogs() {
  fetch("/api/logs?after=0&source=" + logSource).then(function (r) { return r.json(); })
    .then(function (d) {
      lastLogId = d.last_id || 0;
      renderLogLines(d.entries, true);
    })
    .catch(function () {});
}

function renderLogLines(entries, replace) {
  var view = $("logView");
  var lines = entries.filter(function (e) {
    return !logFilter || e.line.toLowerCase().indexOf(logFilter.toLowerCase()) >= 0;
  });
  var html = lines.map(function (e) {
    return '<div class="logline"><span class="ts">' + esc(e.ts) + '</span>' +
      '<span class="src s-' + esc(e.source) + '">' + esc(e.source) + "</span>" +
      '<span class="text">' + esc(e.line) + "</span></div>";
  }).join("");
  if (replace) view.innerHTML = html || '<div class="logline"><span class="text hint">логов нет</span></div>';
  else if (html) view.insertAdjacentHTML("beforeend", html);
  if ($("logAutoscroll").checked) view.scrollTop = view.scrollHeight;
}

document.querySelectorAll(".src-chip").forEach(function (chip) {
  chip.addEventListener("click", function () {
    document.querySelectorAll(".src-chip").forEach(function (c) { c.classList.remove("active"); });
    chip.classList.add("active");
    logSource = chip.getAttribute("data-src");
    refreshLogs();
  });
});
$("logSearch").addEventListener("input", function () {
  logFilter = this.value;
  refreshLogs();
});

/* ---------------- settings ---------------- */

var PROFILE_HINTS = {
  lab: "Учебная мишень: Flask API (8 уязвимостей) + Node-сервис (4 уязвимости), 12 объективных PoC-проверок, 14 функциональных тестов. Контракт логики: target/BASE_LOGIC.md.",
  miniapp: "Мини-приложение «Bookmart» (книжный магазин): 3 уязвимости (IDOR заказа, XSS в отзывах, отрицательное количество), 11 функциональных тестов, строгий контракт бизнес-логики в target/miniapp/BASE_LOGIC.md — на нём демонстрируется архитектор.",
};

function fillForm(cfg) {
  document.querySelectorAll('input[name="profile"]').forEach(function (r) {
    r.checked = r.value === (cfg.profile || "lab");
  });
  currentProfile = cfg.profile || "lab";
  $("profileHint").textContent = PROFILE_HINTS[currentProfile] || "";
  document.querySelectorAll('input[name="provider"]').forEach(function (r) {
    r.checked = r.value === cfg.provider;
  });
  $("ollamaUrl").value = cfg.ollama_url || "http://127.0.0.1:11434";
  $("modelRed").value = (cfg.models || {}).red || "";
  $("modelBlue").value = (cfg.models || {}).blue || "";
  $("modelArch").value = (cfg.models || {}).architect || "";
  $("rounds").value = cfg.rounds || 3;
  $("maxFind").value = cfg.max_findings_per_round || 5;
  $("maxPatch").value = cfg.max_patches_per_round || 4;
  $("archEnabled").checked = cfg.architect_enabled !== false;
  $("allowPoc").checked = !!cfg.allow_llm_poc;
  $("isolationMode").value = cfg.isolation_mode || "host";
  $("patchingMode").value = cfg.patching_mode || "auto";
  var llm = cfg.llm || {};
  $("llmTemp").value = llm.temperature != null ? llm.temperature : 0.2;
  $("llmMaxTok").value = llm.max_tokens || 4096;
  $("llmCtx").value = llm.num_ctx || 16384;
  $("llmStrict").checked = llm.strict_json !== false;
}

function formValues() {
  var prof = document.querySelector('input[name="profile"]:checked');
  var prov = document.querySelector('input[name="provider"]:checked');
  return {
    profile: prof ? prof.value : "lab",
    provider: prov ? prov.value : "mock",
    ollama_url: $("ollamaUrl").value.trim(),
    models: { red: $("modelRed").value.trim(), blue: $("modelBlue").value.trim(),
              architect: $("modelArch").value.trim() },
    rounds: parseInt($("rounds").value, 10) || 3,
    max_findings_per_round: parseInt($("maxFind").value, 10) || 5,
    max_patches_per_round: parseInt($("maxPatch").value, 10) || 4,
    architect_enabled: $("archEnabled").checked,
    allow_llm_poc: $("allowPoc").checked,
    isolation_mode: $("isolationMode").value,
    patching_mode: $("patchingMode").value,
    llm: { temperature: parseFloat($("llmTemp").value) || 0.2,
           max_tokens: parseInt($("llmMaxTok").value, 10) || 4096,
           num_ctx: parseInt($("llmCtx").value, 10) || 16384,
           strict_json: $("llmStrict").checked },
  };
}

function loadSettings() {
  fetch("/api/state?profile=" + currentProfile).then(function (r) { return r.json(); })
    .then(function (d) {
      fillForm(d.config || {});
      $("workdirHint").textContent = d.workdir
        ? ("Последний workdir: " + d.workdir + ". Новый прогон создаёт отдельный каталог runs/.")
        : "Прогонов ещё не было — новый прогон создаст каталог runs/.";
      $("resumeBtn").hidden = !d.can_resume;
      setStatusChip(d.status, d.phase, d.round);
      live.running = d.running;
      $("stopBtn").classList.toggle("hidden", !d.running);
    })
    .catch(function () {});
}

document.querySelectorAll('input[name="profile"]').forEach(function (r) {
  r.addEventListener("change", function () {
    currentProfile = r.value;
    $("profileHint").textContent = PROFILE_HINTS[currentProfile] || "";
    fetch("/api/state?profile=" + currentProfile).then(function (x) { return x.json(); })
      .then(function (d) { fillForm(d.config || {}); })
      .catch(function () {});
  });
});

$("saveBtn").addEventListener("click", function () {
  fetch("/api/config", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(formValues()),
  }).then(function (r) { return r.json(); })
    .then(function (d) { toast(d.ok ? "Конфиг сохранён" : (d.error || "ошибка")); })
    .catch(function () { toast("сеть недоступна"); });
});

$("runBtn").addEventListener("click", function () {
  runRequest(false);
});

$("resumeBtn").addEventListener("click", function () {
  runRequest(true);
});

function runRequest(resume) {
  var body = formValues();
  body.save = true;
  body.resume = !!resume;
  fetch("/api/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  }).then(function (r) { return r.json().then(function (d) { return { code: r.status, d: d }; }); })
    .then(function (res) {
      if (res.code === 200) {
        toast(res.d.resumed ? "Прогон продолжен из сохранённого состояния" : "Прогон запущен");
        resetLive();
        document.querySelector('.navlink[data-view="live"]').click();
      } else {
        toast(res.d.error || "ошибка запуска");
      }
    })
    .catch(function () { toast("сеть недоступна"); });
}

$("checkOllamaBtn").addEventListener("click", function () {
  var url = $("ollamaUrl").value.trim();
  $("ollamaStatus").textContent = "проверяю " + url + " …";
  fetch("/api/ollama/models?url=" + encodeURIComponent(url))
    .then(function (r) { return r.json().then(function (d) { return { code: r.status, d: d }; }); })
    .then(function (res) {
      if (res.code === 200) {
        var names = res.d.models || [];
        $("ollamaModels").innerHTML = names.map(function (n) {
          return '<option value="' + esc(n) + '"></option>';
        }).join("");
        $("ollamaStatus").innerHTML = "Установлены (" + names.length + "): " +
          (names.map(function (n) { return "<code>" + esc(n) + "</code>"; }).join(", ") || "нет ни одной — выполните ollama pull …");
      } else {
        $("ollamaStatus").textContent = res.d.error || "Ollama недоступна";
        $("ollamaStatus").style.color = "var(--danger)";
      }
    })
    .catch(function () { $("ollamaStatus").textContent = "сеть недоступна"; });
});

$("pullBtn").addEventListener("click", function () {
  var model = $("pullModel").value.trim();
  if (!model) { toast("введите имя модели, например hermes3:8b"); return; }
  fetch("/api/ollama/pull", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ model: model, url: $("ollamaUrl").value.trim() }),
  }).then(function (r) { return r.json().then(function (d) { return { code: r.status, d: d }; }); })
    .then(function (res) {
      if (res.code === 200) toast("Загрузка " + model + " началась — прогресс ниже");
      else $("pullStatus").textContent = res.d.error || "ошибка";
    })
    .catch(function () {});
});

document.querySelectorAll(".preset").forEach(function (btn) {
  btn.addEventListener("click", function () {
    $(btn.getAttribute("data-for")).value = btn.getAttribute("data-preset");
  });
});

/* ---------------- SSE ---------------- */

function onEvent(evt) {
  switch (evt.type) {
    case "log":
      if (!$("view-logs").classList.contains("hidden")) {
        if (logSource === "all" || evt.source === logSource) {
          renderLogLines([evt], false);
          lastLogId = Math.max(lastLogId, evt.log_id || 0);
        }
      }
      if (!$("view-live").classList.contains("hidden")) {
        var tail = $("liveLogTail");
        tail.textContent = (tail.textContent === "—" ? "" : tail.textContent) +
          "[" + evt.ts + "] " + evt.source + ": " + evt.line + "\n";
        while (tail.textContent.length > 6000) tail.textContent = tail.textContent.slice(3000);
        tail.scrollTop = tail.scrollHeight;
      }
      break;
    case "phase":
      live.phase = evt.phase;
      if (evt.round) live.round = evt.round;
      if (evt.phase === "red" || evt.phase === "baseline") {
        if (evt.round && evt.round !== live.round) { /* new round already set */ }
        if (evt.phase === "red") { live.findings = {}; live.patches = []; live.architect = null;
          live.rolledBack = false; renderFindings(); renderPatches();
          $("liveArchitect").innerHTML = '<div class="empty">Вердикт появится после патчей blue (до запуска кода).</div>';
          $("liveTests").textContent = "—"; $("liveBaseLogic").textContent = "—"; }
      }
      renderPipeline();
      setStatusChip("running", evt.phase, evt.round);
      break;
    case "finding":
      live.findings[evt.finding.id || Math.random()] = evt.finding;
      renderFindings();
      break;
    case "check_result":
      var f = live.findings[evt.finding_id];
      if (f) {
        f.status = evt.status === "present" ? "confirmed"
          : (evt.status === "fixed" ? "already_fixed" : evt.status);
        f.check_tail = (evt.check_id ? evt.check_id + " -> " : "") + evt.status +
          (evt.tail ? ": " + evt.tail : "");
        renderFindings();
      }
      break;
    case "patches":
      live.patches = (evt.files || []).map(function (file) { return { file: file, round: evt.round }; });
      renderPatches();
      break;
    case "tests":
      if (evt.kind === "base_logic") {
        $("liveBaseLogic").textContent = (evt.skipped ? "ПРОПУЩЕНО (" + evt.skipped + ")"
          : (evt.ok ? "PASS" : "FAIL")) + "\n" + (evt.output || "");
      } else {
        live.tests = evt;
        $("liveTests").textContent = (evt.ok ? "PASS" : "FAIL") + "\n" + (evt.output || "");
      }
      break;
    case "patch_rejected":
      toast("Патч отклонён guard rails: " + evt.file + " — " + evt.reason);
      break;
    case "architect":
      live.architect = { verdict: evt.verdict, violations: evt.violations,
                         notes: evt.notes, rules_checked: evt.rules_checked };
      renderArchitect();
      if (evt.verdict === "reject") toast("Архитектор отверг патчи — будет откат");
      break;
    case "rollback":
      live.rolledBack = true;
      toast({ architect: "Откат: нарушена базовая логика (код не запускался)",
              tests: "Откат: функциональные тесты упали",
              base_logic: "Откат: независимые базовые тесты упали" }[evt.reason] || "Откат");
      renderPatches();
      break;
    case "regression":
      toast("РЕГРЕССИЯ: " + evt.check + " снова уязвима");
      break;
    case "score":
      live.score = evt.score;
      $("liveScore").textContent = "score " + evt.score + " · открыто " + evt.open +
        " · покрытие " + (evt.coverage != null ? evt.coverage + "%" : "—");
      break;
    case "round_done":
      toast("Раунд " + evt.round + " завершён (" + evt.elapsed_s + " c)");
      break;
    case "run_status":
      live.running = evt.status === "running";
      setStatusChip(evt.status, live.phase, live.round);
      if (evt.status === "running") { /* keep */ }
      else {
        $("stopBtn").classList.add("hidden");
        live.phase = null;
        renderPipeline();
        var msg = { finished: "Прогон завершён", stopped: "Прогон остановлен",
                    error: "Прогон упал с ошибкой" }[evt.status] || evt.status;
        if (evt.stop_reason) msg += " (" + evt.stop_reason + ")";
        toast(msg);
        loadOverview();
      }
      break;
    case "run_error":
      toast("Ошибка: " + (evt.error || ""));
      break;
    case "pull":
      if (evt.status === "error") $("pullStatus").textContent = "Ошибка загрузки: " + evt.error;
      else if (evt.status === "success") $("pullStatus").textContent = "Модель " + evt.model + " загружена.";
      else if (evt.pct != null) $("pullStatus").textContent = "Загрузка " + evt.model + ": " + evt.pct + "%";
      else $("pullStatus").textContent = "Загрузка " + evt.model + ": " + evt.status;
      break;
  }
}

function connectSSE() {
  if (SSE) SSE.close();
  SSE = new EventSource("/api/events");
  SSE.onmessage = function (m) {
    try { onEvent(JSON.parse(m.data)); } catch (e) {}
  };
  SSE.onerror = function () { /* EventSource reconnects automatically */ };
}

/* ---------------- boot ---------------- */

connectSSE();
loadOverview();
