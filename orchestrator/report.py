"""Round reports and cumulative summary (Markdown, Russian labels)."""
import os

from . import state as st

SEV_RU = {"critical": "критическая", "high": "высокая", "medium": "средняя", "low": "низкая"}
STATUS_RU = {"open": "ОТКРЫТА", "fixed": "закрыта", "rejected": "отклонена"}
FSTATUS_RU = {
    "confirmed": "ПОДТВЕРЖДЕНА (PoC)",
    "already_fixed": "опровергнута (уязвимости нет/уже закрыта)",
    "unverified": "не подтверждена (нет объективной проверки)",
    "duplicate": "дубль",
}
STOP_RU = {
    "completed": "все запрошенные раунды выполнены",
    "stopped_by_user": "остановлено пользователем",
    "error:models": "ошибка: модели не установлены",
    "error:isolation": "ошибка: изоляция (Docker) недоступна",
    "error:baseline": "ошибка: бейзлайн-тесты на resume не прошли",
}


def _csv_append(workdir, row):
    path = os.path.join(workdir, "metrics.csv")
    new = not os.path.exists(path)
    with open(path, "a", encoding="utf-8") as f:
        if new:
            f.write("round,findings,confirmed,refuted,unverified,duplicates,precision,"
                    "fixed_this_round,open_total,score,coverage_pct,regressions,"
                    "tests_after,elapsed_s\n")
        f.write(",".join(str(x) for x in row) + "\n")


def round_report(workdir, cfg, n, round_data):
    lines = ["# Раунд %d — отчёт" % n, ""]
    lines.append("Модели: red=`%s`, blue=`%s`, провайдер: `%s`, изоляция: `%s`" % (
        cfg["models"]["red"], cfg["models"]["blue"], cfg.get("provider", "mock"),
        (cfg.get("isolation") or {}).get("mode", "host")))
    lines.append("")
    lines.append("## Атака (red) — вердикты находок")
    lines.append("Находок: **%d** (подтверждено: %d, опровергнуто: %d, "
                 "не проверено: %d, дублей: %d)" % (
        round_data["findings_total"], round_data["confirmed"],
        round_data.get("rejected", 0), round_data.get("unverified", 0),
        round_data.get("duplicates", 0)))
    for f in round_data["findings"]:
        lines.append("")
        lines.append("- **%s** [%s, %s, %s] — %s" % (
            f["id"], f["severity"], f.get("cwe", ""), f.get("file", ""), f["title"]))
        lines.append("  - вердикт: %s — %s" % (
            FSTATUS_RU.get(f.get("status"), f.get("status")),
            (": " + f["check_tail"]) if f.get("check_tail") else ""))
        if f.get("evidence"):
            lines.append("  - доказательство: `%s`" % f["evidence"])
    lines.append("")
    lines.append("## Защита (blue) — точечные патчи")
    if round_data["patches"]:
        lines.append("Применены патчи к файлам: %s" % ", ".join(
            "`%s`" % p for p in round_data["patches"]))
    else:
        lines.append("Применённых патчей нет.")
    for rej in round_data.get("rejected") or []:
        lines.append("- ОТКЛОНЁН guard rails: `%s` — %s" % (rej["file"], rej["reason"]))
    lines.append("Функциональные тесты после патча: **%s**" % round_data["tests_after"])
    if round_data.get("base_logic"):
        bl = round_data["base_logic"]
        if bl.get("skipped"):
            lines.append("Независимые базовые тесты: пропущены (%s)" % bl["skipped"])
        else:
            lines.append("Независимые базовые тесты (BASE_LOGIC.md): **%s**" % (
                "PASS" if bl["ok"] else "FAIL"))
    if round_data.get("rolled_back"):
        lines.append("Патчи раунда откатены.")
    lines.append("")
    arch = round_data.get("architect")
    lines.append("## Архитектор (вердикт ДО запуска изменённого кода)")
    if arch is None:
        lines.append("Проверка не выполнялась (патчей не было или архитектор отключён).")
    else:
        lines.append("Вердикт: **%s**" % arch.get("verdict", ""))
        if arch.get("rules_checked"):
            lines.append("Проверенные правила: %s" % ", ".join(
                "`%s`" % r for r in arch["rules_checked"]))
        if arch.get("violations"):
            for v in arch["violations"]:
                lines.append("- Нарушение `%s` в `%s` (%s): %s" % (
                    v.get("rule", "-"), v.get("file", "-"),
                    v.get("severity", "-"), v.get("problem", "")))
        if arch.get("notes"):
            lines.append("Заметки: %s" % arch["notes"])
    lines.append("")
    lines.append("## Перепроверка (регрессии)")
    if round_data["reverify"]:
        for cid, res in round_data["reverify"]:
            mark = {"fixed": "закрыта", "present": "ОТКРЫТА", "inconclusive": "неопределённо"}[res]
            lines.append("- `%s`: %s" % (cid, mark))
    else:
        lines.append("Перепроверка не требовалась.")
    lines.append("")
    lines.append("## Метрики раунда")
    m = round_data["metrics"]
    lines.append("- Precision red: %.0f%%" % (m["precision"] * 100))
    lines.append("- Закрыто в этом раунде: %d" % m["fixed_this_round"])
    lines.append("- Открыто (кумулятивно): %d" % m["open_total"])
    lines.append("- Security score: **%d** из макс. %d (вес открытых, меньше — лучше)"
                 % (m["score"], m.get("max_score", 0)))
    lines.append("- Покрытие чеками: %.0f%% (%d из %d)" % (
        m.get("coverage_pct", 0), m.get("checks_known", 0), m.get("checks_total", 0)))
    lines.append("- Регрессии ранее закрытых: %s" % ("да" if m["regressions"] else "нет"))
    lines.append("- Время раунда: %.1f c" % round_data["elapsed_s"])
    lines.append("")
    path = os.path.join(workdir, "reports", "round_%d.md" % n)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    _csv_append(workdir, [n, m["findings_total"], m["confirmed"],
                          m.get("refuted", 0), m.get("unverified", 0),
                          m.get("duplicates", 0), "%.2f" % m["precision"],
                          m["fixed_this_round"], m["open_total"], m["score"],
                          "%.1f" % m.get("coverage_pct", 0), m["regressions"],
                          round_data["tests_after"], "%.1f" % round_data["elapsed_s"]])


def _conclusion(reg, profile_checks, lines, checks_seen=None):
    """Distinguish 'no findings' from 'no confirmed vulnerabilities' (item 9)."""
    cov, known = st.coverage(reg, profile_checks, checks_seen)
    lines.append("Покрытие чеками: %.0f%% (%d из %d)" % (cov * 100, known,
                                                         len(profile_checks)))
    if st.open_count(reg) == 0 and reg:
        lines.append("Все подтверждённые уязвимости закрыты. Security score: %d."
                     % st.score(reg))
        lines.append("Дальнейшие шаги: повысить модель, добавить раунды, "
                     "подключить реальное приложение.")
    elif reg:
        lines.append("Открытых подтверждённых уязвимостей: %d (score %d)." % (
            st.open_count(reg), st.score(reg)))
        for cid, v in sorted(reg.items()):
            if v.get("status") == "open":
                lines.append("- `%s` [%s] — %s" % (cid, v.get("severity"),
                                                   v.get("title", "")))
    elif cov < 0.5:
        lines.append("Подтверждённых уязвимостей нет, НО покрытие чеками низкое "
                     "(%.0f%%). Это НЕ доказывает безопасность: атака могла просто "
                     "не дотянуться до проверяемых классов дефектов. Расширяйте "
                     "набор PoC-проверок в checks/." % (cov * 100))
    else:
        lines.append("Подтверждённых уязвимостей нет при покрытии %.0f%% — "
                     "все классы дефектов с объективными проверками не "
                     "воспроизводятся. Остаются классы БЕЗ чеков: дополняйте "
                     "проверки, SAST и ручной пентест." % (cov * 100))


def summary(workdir, state, cfg=None):
    from . import verifier
    profile = (cfg or {}).get("profile", "lab") if cfg else "lab"
    profile_checks = verifier.PROFILE_CHECKS.get(profile, verifier.ALL_CHECKS)
    reg = state["registry"]
    meta = state.get("run_meta") or {}
    profile_checks_full = profile_checks
    lines = ["# Итоги эксперимента", ""]
    lines.append("Раундов завершено: %d" % state["rounds_done"])
    reason = STOP_RU.get(meta.get("stop_reason"), meta.get("stop_reason"))
    if reason:
        lines.append("Причина завершения: %s" % reason)
    if meta.get("llm"):
        lines.append("LLM-вызовы: %d (ошибок: %s, токенов: %s, время: %s c)" % (
            meta["llm"].get("calls", 0), meta["llm"].get("errors", 0),
            meta["llm"].get("total_tokens", 0), meta["llm"].get("duration_s", 0)))
    lines.append("")
    lines.append("## Реестр подтверждённых уязвимостей")
    lines.append("")
    lines.append("| id | severity | статус | найдена (раунд) | закрыта (раунд) | доказательство |")
    lines.append("|---|---|---|---|---|---|")
    for cid, v in sorted(reg.items()):
        lines.append("| `%s` | %s | %s | %s | %s | `%s` |" % (
            cid, SEV_RU.get(v.get("severity"), v.get("severity")),
            STATUS_RU.get(v.get("status"), v.get("status")),
            v.get("round_found", "-"), v.get("round_fixed", "-"),
            v.get("evidence") or "-"))
    lines.append("")
    lines.append("## Метрики по раундам")
    lines.append("")
    lines.append("| раунд | находок | подтверждено | опровергнуто | не проверено | precision | закрыто | открыто | score | покрытие | регрессии |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
    for r in state["rounds"]:
        m = r["metrics"]
        lines.append("| %d | %d | %d | %s | %s | %.0f%% | %d | %d | %d | %.0f%% | %s |" % (
            r["n"], m["findings_total"], m["confirmed"], m.get("refuted", 0),
            m.get("unverified", 0), m["precision"] * 100,
            m["fixed_this_round"], m["open_total"], m["score"],
            m.get("coverage_pct", 0), "да" if m["regressions"] else "нет"))
    lines.append("")
    lines.append("## Вывод")
    lines.append("")
    _conclusion(reg, profile_checks_full, lines, state.get("checks_seen"))
    lines.append("")
    lines.append("Диагностика: `diagnostics/llm/` (запросы/ответы/токены), "
                 "`evidence/` (пруфы проверок), `logs/` (полные логи).")
    lines.append("")
    path = os.path.join(workdir, "reports", "summary.md")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return path
