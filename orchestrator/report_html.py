"""Static HTML report (reports/dashboard.html) for CLI runs, no dependencies.

Same flat visual language as the web UI: light/dark themes via tokens,
hairline borders, one accent color, no gradients or glass effects.
"""
import html
import os
import time

from . import state as st
from .report import SEV_RU, STATUS_RU

E = html.escape
FONT_STACK = ('-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Inter",'
              '"Helvetica Neue",Arial,sans-serif')
MONO_STACK = 'ui-monospace,SFMono-Regular,"JetBrains Mono",Consolas,monospace'

STYLE = """
:root{--bg:#f5f6f8;--surface:#fff;--surface2:#eef0f3;--ink:#17202a;--ink2:#5c6773;
--ink3:#8a94a0;--line:#e1e5ea;--line2:#cfd5db;--accent:#2563eb;--ok:#1a7f37;
--ok-soft:#e6f4ea;--warn:#9a6700;--warn-soft:#fbf0d3;--danger:#cf222e;--danger-soft:#fdeaea}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){
--bg:#0d1117;--surface:#161b22;--surface2:#21262d;--ink:#e6edf3;--ink2:#99a1ab;
--ink3:#6e7681;--line:#30363d;--line2:#3d444d;--accent:#4493f8;--ok:#3fb950;
--ok-soft:#12261a;--warn:#d29922;--warn-soft:#2a2210;--danger:#f85149;--danger-soft:#2d1517}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-family:__FONT__;
font-size:14px;line-height:1.5}
.wrap{max-width:1080px;margin:0 auto;padding:24px 20px 48px}
.top{display:flex;align-items:baseline;gap:14px;flex-wrap:wrap;
border-bottom:1px solid var(--line2);padding-bottom:12px;margin-bottom:18px}
h1{margin:0;font-size:20px;font-weight:700}
.sub{color:var(--ink2);font-size:13px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
gap:12px;margin-bottom:18px}
.stat{background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.stat .l{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--ink3)}
.stat .v{font-size:26px;font-weight:700;margin-top:4px}
.stat .v.good{color:var(--ok)}.stat .v.bad{color:var(--danger)}.stat .v.warn{color:var(--warn)}
.stat .h{font-size:11.5px;color:var(--ink3)}
.card{background:var(--surface);border:1px solid var(--line);border-radius:8px;
padding:16px;margin-bottom:16px}
.card h2{margin:0 0 12px;font-size:13px;font-weight:700;text-transform:uppercase;
letter-spacing:.06em;color:var(--ink3)}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{text-align:left;font-size:11px;font-weight:700;text-transform:uppercase;
letter-spacing:.06em;color:var(--ink3);padding:6px 10px;
border-bottom:1px solid var(--line2);white-space:nowrap}
td{padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:none}
code{font-family:__MONO__;font-size:12px;background:var(--surface2);
border:1px solid var(--line);border-radius:4px;padding:1px 5px;white-space:nowrap}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11.5px;font-weight:700}
.b-critical{background:var(--danger);color:#fff}
.b-high{background:var(--danger-soft);color:var(--danger)}
.b-medium{background:var(--warn-soft);color:var(--warn)}
.b-low{background:var(--surface2);color:var(--ink2)}
.b-open{background:var(--danger-soft);color:var(--danger)}
.b-fixed{background:var(--ok-soft);color:var(--ok)}
.b-neutral{background:var(--surface2);color:var(--ink2)}
.empty{color:var(--ink2);font-size:13px;border:1px dashed var(--line2);
border-radius:6px;padding:12px 14px;background:var(--surface2)}
footer{margin-top:20px;color:var(--ink3);font-size:12px}
""".replace("__FONT__", FONT_STACK).replace("__MONO__", MONO_STACK)

THEME_JS = """
(function(){
try{var m=localStorage.getItem('rb-theme');if(m)document.documentElement.setAttribute('data-theme',m);}catch(e){}
})();
"""


def _sev(sev):
    return '<span class="badge b-%s">%s</span>' % (E(str(sev or "medium")),
                                                   E(SEV_RU.get(sev, str(sev))))


def _st(status):
    cls = {"open": "b-open", "fixed": "b-fixed"}.get(status, "b-neutral")
    return '<span class="badge %s">%s</span>' % (cls, E(STATUS_RU.get(status, str(status))))


def _stat(label, value, cls, hint):
    return ('<div class="stat"><div class="l">%s</div><div class="v %s">%s</div>'
            '<div class="h">%s</div></div>' % (E(label), cls, E(value), E(hint)))


def dashboard(workdir, cfg, state):
    reg = state["registry"]
    score = st.score(reg)
    max_score = sum(st.WEIGHTS.get(v.get("severity", "medium"), 4) for v in reg.values()) or 0
    open_n = st.open_count(reg)
    fixed_n = sum(1 for v in reg.values() if v.get("status") == "fixed")
    tot_f = sum(r.get("findings_total", 0) for r in state["rounds"])
    tot_c = sum(r.get("confirmed", 0) for r in state["rounds"])
    precision = (tot_c / tot_f) if tot_f else 0.0
    n_reg = len(state.get("regressions") or [])
    from . import verifier
    profile_checks = verifier.PROFILE_CHECKS.get(
        (cfg.get("profile") or "lab") if cfg else "lab", verifier.ALL_CHECKS)
    cov, cov_known = st.coverage(reg, profile_checks, state.get("checks_seen"))
    stop = (state.get("run_meta") or {}).get("stop_reason") or ""

    parts = [
        "<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">",
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>RedBlue Lab — отчёт</title><style>", STYLE, "</style></head><body>",
        '<div class="wrap">',
        '<div class="top"><h1>RedBlue Lab — отчёт прогона</h1>'
        '<span class="sub">провайдер: <code>%s</code> · red: <code>%s</code> · blue: <code>%s</code>'
        " · раундов: %d · обновлён: %s</span></div>"
        % (E(str(cfg.get("provider", "mock"))), E(str(cfg["models"]["red"])),
           E(str(cfg["models"]["blue"])), state.get("rounds_done", 0),
           E(time.strftime("%Y-%m-%d %H:%M:%S"))),
        '<div class="stats">',
        _stat("Security score", str(score), "good" if score == 0 and reg else ("bad" if score else ""),
              "из макс. %d (меньше — лучше)" % max_score),
        _stat("Открыто", str(open_n), "bad" if open_n else "good", "подтверждённых уязвимостей"),
        _stat("Закрыто", str(fixed_n), "good", "за все раунды"),
        _stat("Precision red", "%.0f%%" % (precision * 100), "", "%d из %d гипотез" % (tot_c, tot_f)),
        _stat("Архитектор", "%d/%d" % (sum(1 for r in state["rounds"]
                                           if (r.get("architect") or {}).get("verdict") == "approve"),
                                       sum(1 for r in state["rounds"]
                                           if (r.get("architect") or {}).get("verdict") == "reject")),
              "", "одобрено / отвергнуто"),
        _stat("Регрессии", str(n_reg), "warn" if n_reg else "good", "reopen закрытых"),
        _stat("Покрытие", "%.0f%%" % (cov * 100), "good" if cov >= 0.8 else "warn",
              "%d из %d чеков профиля" % (cov_known, len(profile_checks))),
        "</div>",
    ]
    if stop:
        parts.append('<div class="card"><h2>Причина завершения</h2>'
                     '<div class="empty">%s</div></div>' % E(stop))

    if reg:
        rows = "".join(
            "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td>"
            "<td>%s</td><td>%s</td><td>%s</td></tr>"
            % (E(str(cid)), E(str(v.get("title", ""))), _sev(v.get("severity", "medium")),
               E(str(v.get("cwe", "") or "-")), E(str(v.get("file", "") or "-")),
               _st(v.get("status", "")), E(str(v.get("round_found", "-"))),
               E(str(v.get("round_fixed", "-"))))
            for cid, v in sorted(reg.items()))
        parts.append('<div class="card"><h2>Реестр подтверждённых уязвимостей</h2>'
                     "<table><thead><tr><th>Чек</th><th>Уязвимость</th><th>Severity</th><th>CWE</th>"
                     "<th>Файл</th><th>Статус</th><th>Найдена</th><th>Закрыта</th></tr></thead>"
                     "<tbody>%s</tbody></table></div>" % rows)
    else:
        parts.append('<div class="card"><h2>Реестр подтверждённых уязвимостей</h2>'
                     '<div class="empty">Подтверждённых уязвимостей нет.</div></div>')

    if state["rounds"]:
        rows = "".join(
            "<tr><td><b>%d</b></td><td>%d</td><td>%d</td><td>%.0f%%</td><td>%d</td><td>%d</td>"
            "<td><b>%d</b></td><td>%.0f%%</td><td>%s</td><td>%s</td><td>%.1f c</td></tr>"
            % (r.get("n", 0), r.get("metrics", {}).get("findings_total", 0),
               r.get("metrics", {}).get("confirmed", 0),
               (r.get("metrics", {}).get("precision") or 0) * 100,
               r.get("metrics", {}).get("fixed_this_round", 0),
               r.get("metrics", {}).get("open_total", 0),
               r.get("metrics", {}).get("score", 0),
               r.get("metrics", {}).get("coverage_pct", 0),
               ((r.get("architect") or {}).get("verdict") or "-"),
               E(str(r.get("tests_after", ""))),
               r.get("elapsed_s", 0))
            for r in state["rounds"])
        parts.append('<div class="card"><h2>Метрики по раундам</h2>'
                     "<table><thead><tr><th>Раунд</th><th>Находок</th><th>Подтв.</th>"
                     "<th>Precision</th><th>Закрыто</th><th>Открыто</th><th>Score</th>"
                     "<th>Покрытие</th><th>Архитектор</th><th>Тесты</th><th>Время</th></tr></thead>"
                     "<tbody>%s</tbody></table></div>" % rows)
    else:
        parts.append('<div class="card"><h2>Метрики по раундам</h2>'
                     '<div class="empty">Раунды ещё не завершены.</div></div>')

    parts.append("<footer>architect: <code>%s</code> · allow_llm_poc: %s · Ollama: <code>%s</code>"
                 "</footer>" % (E(str(cfg["models"].get("architect", "-"))),
                                E(str(cfg.get("allow_llm_poc", False))),
                                E(str(cfg.get("ollama_url", "")))))
    parts.append("</div><script>%s</script></body></html>" % THEME_JS)

    path = os.path.join(workdir, "reports", "dashboard.html")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(parts))
    return path
