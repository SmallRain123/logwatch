from __future__ import annotations

from logwatch.config import Config
from logwatch.rules import safe_text
from logwatch.store import Store
from logwatch.timeutil import fmt_ts

_SEV_ORDER = {"CRITICAL": 0, "ERROR": 1, "WARNING": 2, "INFO": 3}


def _blen(text: str) -> int:
    return len(text.encode("utf-8"))


def _clip_bytes(text: str, limit: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text
    return encoded[: max(0, limit - 3)].decode("utf-8", "ignore") + "…"


def daily_data(store: Store, cfg: Config, day: str) -> dict:
    summary = store.summary(day)
    top: list[dict] = []
    for row in store.top_fingerprints(day, cfg.report.top_errors):
        samples = store.samples(day, row["fingerprint"], cfg.report.samples_per_error)
        top.append({**row, "samples": samples})
    return {
        "day": day,
        "total": summary["total"],
        "by_severity": summary["by_severity"],
        "by_source": summary["by_source"],
        "by_rule": summary["by_rule"],
        "first_ts": summary["first_ts"],
        "last_ts": summary["last_ts"],
        "top": top,
        "distinct_types": store.distinct_fingerprints(day),
        "shown_events": sum(item["count"] for item in top),
    }


def window_data(store: Store, cfg: Config, start: float, end: float) -> dict:
    summary = store.summary_between(start, end)
    top: list[dict] = []
    for row in store.top_fingerprints_between(start, end, cfg.report.top_errors):
        samples = store.samples_between(
            start, end, row["fingerprint"], cfg.report.samples_per_error
        )
        top.append({**row, "samples": samples})
    return {
        "start": start,
        "end": end,
        "total": summary["total"],
        "by_severity": summary["by_severity"],
        "by_source": summary["by_source"],
        "by_rule": summary["by_rule"],
        "first_ts": summary["first_ts"],
        "last_ts": summary["last_ts"],
        "top": top,
        "distinct_types": store.distinct_fingerprints_between(start, end),
        "shown_events": sum(item["count"] for item in top),
    }


def _div(md: str) -> dict:
    return {"tag": "div", "text": {"tag": "lark_md", "content": md}}


def _note(text: str) -> dict:
    return {"tag": "note", "elements": [{"tag": "plain_text", "content": text}]}


def _card(title: str, template: str, elements: list[dict]) -> dict:
    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "template": template,
            "title": {"tag": "plain_text", "content": title},
        },
        "elements": elements,
    }


def _sev_text(rows: list[dict]) -> str:
    ordered = sorted(rows, key=lambda r: _SEV_ORDER.get(r["severity"], 9))
    return " · ".join(f"{safe_text(r['severity'], 20)} {r['count']}" for r in ordered)


def _sources_md(data: dict, limit: int = 10) -> str:
    rows = data.get("by_source") or []
    if not rows:
        return ""
    lines = ["**按来源**"]
    for row in rows[:limit]:
        lines.append(f"- {safe_text(row['source'], 80)}：{row['count']} 次")
    if len(rows) > limit:
        rest = sum(r["count"] for r in rows[limit:])
        lines.append(f"- 其他 {len(rows) - limit} 个来源：{rest} 次")
    rules = data.get("by_rule") or []
    if rules:
        rule_text = " · ".join(
            f"{safe_text(r['rule'], 40)} {r['count']}" for r in rules[:6]
        )
        if len(rules) > 6:
            rule_text += " · …"
        lines.append(f"规则：{rule_text}")
    return "\n".join(lines)


def _top_md(cfg: Config, data: dict, budget: int) -> str:
    top = data.get("top") or []
    if not top:
        return ""
    header = f"**错误明细（共 {data['distinct_types']} 类，按次数排序）**"
    blocks = [header]
    used = _blen(header)
    shown = 0
    for idx, item in enumerate(top, 1):
        lines = [
            f"**{idx}. × {item['count']} · {safe_text(item['severity'], 20)}**",
            f"`{safe_text(item['fingerprint'], 180)}`",
        ]
        for sample in item.get("samples") or []:
            where = sample.get("origin") or sample.get("source") or "-"
            lines.append(
                f"- {fmt_ts(sample['ts'], cfg.tz, '%m-%d %H:%M:%S')} · "
                f"{safe_text(where, 50)} · `{safe_text(sample['message'], 220)}`"
            )
        block = "\n".join(lines)
        if used + _blen(block) + 2 > budget:
            if shown == 0:
                cut = max(0, budget - used - 30)
                if cut > 60:
                    blocks.append(_clip_bytes(block, cut))
                    shown = 1
            break
        blocks.append(block)
        used += _blen(block) + 2
        shown += 1

    hidden = len(top) - shown
    if hidden > 0:
        msg = f"_其余 {hidden} 类错误未在卡片内展开"
        extra = data["distinct_types"] - len(top)
        if extra > 0:
            msg += f"（还有 {extra} 类未进入 Top {len(top)}）"
        msg += "，完整明细保存在本地数据库。_"
        blocks.append(msg)
    return "\n\n".join(blocks)


def build_daily_card(cfg: Config, data: dict) -> dict:
    day = data["day"]
    total = data["total"]
    footer = _note(
        f"时区 {cfg.timezone} · 轮询 {cfg.poll_interval}s · "
        f"保留 {cfg.retention_days} 天 · 完整明细存于 {cfg.state_db.name}"
    )
    if total == 0:
        elements = [
            _div(f"**{day} 全天未发现错误告警。**"),
            _div("如需调整识别规则或日志来源，请编辑配置后重启 logwatch。"),
            footer,
        ]
        return _card(f"日志告警日报 | {day} · 0 次", "green", elements)

    sev = _sev_text(data["by_severity"])
    summary = f"**共 {total} 次告警**" + (f"（{sev}）" if sev else "")
    summary += (
        f"\n统计区间：{fmt_ts(data['first_ts'], cfg.tz)} 至 "
        f"{fmt_ts(data['last_ts'], cfg.tz)}（{cfg.timezone}）"
    )
    sources = _sources_md(data)
    footer_text = (
        f"时区 {cfg.timezone} · 轮询 {cfg.poll_interval}s · "
        f"保留 {cfg.retention_days} 天 · 完整明细存于 {cfg.state_db.name}"
    )
    budget = (
        cfg.report.max_card_chars
        - _blen(summary)
        - _blen(sources)
        - _blen(footer_text)
        - 300
    )
    top_md = _top_md(cfg, data, max(600, budget))

    elements = [_div(summary)]
    if sources:
        elements.append(_div(sources))
    if top_md:
        elements.append(_div(top_md))
    elements.append(footer)
    severities = {row["severity"] for row in data["by_severity"]}
    template = "red" if severities & {"CRITICAL", "ERROR"} else "orange"
    return _card(f"日志告警日报 | {day} · {total} 次", template, elements)


def build_alert_card(
    cfg: Config, data: dict, window_seconds: int, threshold: int
) -> dict:
    total = data["total"]
    minutes = max(1, round(window_seconds / 60))
    sev = _sev_text(data["by_severity"])
    summary = (
        f"**近 {minutes} 分钟检测到 {total} 次告警**（阈值 {threshold} 次）"
        + (f"\n级别：{sev}" if sev else "")
        + f"\n统计区间：{fmt_ts(data['start'], cfg.tz, '%H:%M:%S')} – "
        f"{fmt_ts(data['end'], cfg.tz, '%H:%M:%S')}（{cfg.timezone}）"
    )
    sources = _sources_md(data, limit=6)
    footer_text = (
        f"冷却 {cfg.alert.cooldown_seconds // 60} 分钟内不重复告警 · "
        f"完整日报每天 {cfg.report.daily_at.strftime('%H:%M')} 推送"
    )
    budget = (
        cfg.report.max_card_chars
        - _blen(summary)
        - _blen(sources)
        - _blen(footer_text)
        - 300
    )
    top_md = _top_md(cfg, data, max(600, budget))

    elements = [_div(summary)]
    if sources:
        elements.append(_div(sources))
    if top_md:
        elements.append(_div(top_md))
    elements.append(_note(footer_text))
    template = "red" if total >= threshold * 2 else "orange"
    return _card(f"🚨 告警激增 | 近 {minutes} 分钟 {total} 次", template, elements)


def build_test_card(cfg: Config) -> dict:
    sources = "、".join(f"{s.type}/{s.name}" for s in cfg.enabled_sources) or "无"
    rules = "、".join(f"{r.name}({r.severity})" for r in cfg.rules if r.enabled)
    md = "\n".join(
        [
            "**Logwatch 测试消息**",
            f"- 配置文件：`{safe_text(str(cfg.path), 200)}`",
            f"- 时区：{cfg.timezone} · 轮询间隔：{cfg.poll_interval}s",
            f"- 启用来源：{safe_text(sources, 400)}",
            f"- 启用规则：{safe_text(rules, 400)}",
            f"- 每日汇总：{cfg.report.daily_at.strftime('%H:%M')}"
            f"（前一天，top {cfg.report.top_errors}）",
            f"- 实时告警：{'开启' if cfg.alert.enabled else '关闭'}"
            f"（{cfg.alert.window_seconds}s 内 ≥ {cfg.alert.threshold} 次）",
            f"- 飞书 webhook：{'已配置' if cfg.has_webhook else '未配置'}",
        ]
    )
    return _card("Logwatch 测试消息", "blue", [_div(md)])
