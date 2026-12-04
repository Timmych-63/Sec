"""Round reports and cumulative summary (Markdown, Russian labels)."""
import os

from . import state as st

SEV_RU = {"critical": "критическая", "high": "высокая", "medium": "средняя", "low": "низкая"}
STATUS_RU = {"open": "ОТКРЫТА", "fixed": "закрыта", "rejected": "отклонена"}


def _csv_append(workdir, row):
    path = os.path.join(workdir, "metrics.csv")
    new = not os.path.exists(path)
    with open(path, "a", encoding="utf-8") as f:
        if new:
            f.write("round,findings,confirmed,rejected,unverified,precision,fixed_this_round,"
                    "open_total,score,regressions,tests_after,elapsed_s\n")
        f.write(",".join(str(x) for x in row) + "\n")


def round_report(workdir, cfg, n, round_data):
    lines = ["# Раунд %d — отчёт" % n, ""]
    lines.append("Модели: red=`%s`, blue=`%s`, провайдер: `%s`" % (
        cfg["models"]["red"], cfg["models"]["blue"], cfg.get("provider", "mock")))
    lines.append("")
    lines.append("## Атака (red)")
    lines.append("Находок: **%d** (подтверждено: %d, отклонено: %d, не проверено: %d)" % (
        round_data["findings_total"], round_data["confirmed"],
        round_data["rejected"], round_data["unverified"]))
    for f in round_data["findings"]:
        lines.append("")
        lines.append("- **%s** [%s, %s, %s] — %s" % (
            f["id"], f["severity"], f.get("cwe", ""), f.get("file", ""), f["title"]))
        lines.append("  - статус проверки: `%s`%s" % (
            f["status"], (": " + f["check_tail"]) if f.get("check_tail") else ""))
    lines.append("")
    lines.append("## Защита (blue)")
    if round_data["patches"]:
        lines.append("Применены патчи к файлам: %s" % ", ".join(
            "`%s`" % p for p in round_data["patches"]))
    else:
        lines.append("Патчей не было.")
    lines.append("Функциональные тесты после патча: **%s**" % round_data["tests_after"])
    if round_data.get("rolled_back"):
        lines.append("Патчи раунда откатены.")
    lines.append("")
    arch = round_data.get("architect")
    lines.append("## Архитектор (соответствие базовой логике)")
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
    lines.append("- Security score (вес открытых уязвимостей): **%d** (меньше — лучше)" % m["score"])
    lines.append("- Регрессии ранее закрытых: %s" % ("да" if m["regressions"] else "нет"))
    lines.append("- Время раунда: %.1f c" % round_data["elapsed_s"])
    lines.append("")
    path = os.path.join(workdir, "reports", "round_%d.md" % n)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    _csv_append(workdir, [n, m["findings_total"], m["confirmed"], m["rejected"],
                          m["unverified"], "%.2f" % m["precision"], m["fixed_this_round"],
                          m["open_total"], m["score"], m["regressions"],
                          round_data["tests_after"], "%.1f" % round_data["elapsed_s"]])


def summary(workdir, state):
    reg = state["registry"]
    lines = ["# Итоги эксперимента", ""]
    lines.append("Раундов завершено: %d" % state["rounds_done"])
    lines.append("")
    lines.append("## Реестр подтверждённых уязвимостей")
    lines.append("")
    lines.append("| id | severity | статус | найдена (раунд) | закрыта (раунд) |")
    lines.append("|---|---|---|---|---|")
    for cid, v in sorted(reg.items()):
        lines.append("| `%s` | %s | %s | %s | %s |" % (
            cid, SEV_RU.get(v.get("severity"), v.get("severity")),
            STATUS_RU.get(v.get("status"), v.get("status")),
            v.get("round_found", "-"), v.get("round_fixed", "-")))
    lines.append("")
    lines.append("## Метрики по раундам")
    lines.append("")
    lines.append("| раунд | находок | подтверждено | precision | закрыто | открыто | score | регрессии |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for r in state["rounds"]:
        m = r["metrics"]
        lines.append("| %d | %d | %d | %.0f%% | %d | %d | %d | %s |" % (
            r["n"], m["findings_total"], m["confirmed"], m["precision"] * 100,
            m["fixed_this_round"], m["open_total"], m["score"],
            "да" if m["regressions"] else "нет"))
    lines.append("")
    lines.append("## Вывод")
    lines.append("")
    if st.open_count(reg) == 0 and reg:
        lines.append("Все подтверждённые уязвимости закрыты. Security score: %d." % st.score(reg))
        lines.append("Дальнейшие шаги: повысить модель, добавить раунды, расширить проверки, "
                     "подключить реальное приложение.")
    elif reg:
        lines.append("Открытых подтверждённых уязвимостей: %d (score %d)." % (
            st.open_count(reg), st.score(reg)))
        for cid, v in sorted(reg.items()):
            if v.get("status") == "open":
                lines.append("- `%s` [%s] — %s" % (cid, v.get("severity"), v.get("title", "")))
    else:
        lines.append("Подтверждённых уязвимостей нет. Это может значить как отсутствие "
                     "уязвимостей, так и слабую атаку (модель/промпт/полнота проверок).")
    lines.append("")
    path = os.path.join(workdir, "reports", "summary.md")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return path
