from __future__ import annotations

import logging
import signal
import time
from datetime import datetime, timedelta

from logwatch.collectors import PollStats, build_collectors
from logwatch.config import Config
from logwatch.feishu import FeishuError, send_card
from logwatch.report import (
    build_alert_card,
    build_daily_card,
    daily_data,
    window_data,
)
from logwatch.store import Store
from logwatch.timeutil import day_str

log = logging.getLogger("logwatch.runner")


class Runner:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.store = Store(cfg.state_db)
        self.collectors = build_collectors(cfg, self.store, log)
        self._stop = False
        self._last_webhook_warning = 0.0

    def close(self) -> None:
        self.store.close()

    # ---------- 采集 ----------

    def poll_once(self) -> list[PollStats]:
        results: list[PollStats] = []
        for collector in self.collectors:
            try:
                events, stats = collector.collect()
            except Exception as exc:  # 单个来源不能拖垮整个循环
                log.exception("采集失败 source=%s", collector.source.name)
                results.append(
                    PollStats(source=collector.source.name, warnings=[f"采集失败：{exc}"])
                )
                continue

            now = time.time()
            rows = [
                {
                    "day": day_str(event.ts, self.cfg.tz),
                    "ts": event.ts,
                    "collected_at": now,
                    "source": event.source,
                    "origin": event.origin,
                    "severity": event.severity,
                    "rule": event.rule,
                    "fingerprint": event.fingerprint,
                    "message": event.message,
                }
                for event in events
            ]
            if rows:
                self.store.add_events(rows)
            results.append(stats)
            log.info(
                "采集完成 source=%s 读取行=%d 新增告警=%d",
                collector.source.name,
                stats.lines_read,
                len(rows),
            )
            for warning in stats.warnings:
                log.warning("%s: %s", collector.source.name, warning)
        return results

    # ---------- 实时阈值告警 ----------

    def check_alert(
        self, *, now: float | None = None, dry_run: bool = False, force: bool = False
    ) -> dict | None:
        if not self.cfg.alert.enabled:
            return None
        now = time.time() if now is None else now
        start = now - self.cfg.alert.window_seconds
        total = self.store.count_between(start, now)
        if total < self.cfg.alert.threshold:
            return None

        if not dry_run and not force:
            last = self.store.meta_get("alert_last_sent")
            if last:
                try:
                    elapsed = now - float(last)
                except ValueError:
                    elapsed = self.cfg.alert.cooldown_seconds
                if elapsed < self.cfg.alert.cooldown_seconds:
                    log.info(
                        "窗口内 %d 次告警，但仍在冷却期（%.0fs < %ds）",
                        total,
                        elapsed,
                        self.cfg.alert.cooldown_seconds,
                    )
                    return None

        data = window_data(self.store, self.cfg, start, now)
        card = build_alert_card(
            self.cfg, data, self.cfg.alert.window_seconds, self.cfg.alert.threshold
        )
        if dry_run:
            return card
        if not self.cfg.has_webhook:
            self._warn_no_webhook()
            return None
        send_card(
            self.cfg.feishu.webhook,
            self.cfg.feishu.secret,
            card,
            keyword=self.cfg.feishu.keyword,
        )
        self.store.meta_set("alert_last_sent", str(now))
        log.warning("已推送实时告警：近窗口 %d 次（阈值 %d）", total, self.cfg.alert.threshold)
        return card

    # ---------- 每日汇总 ----------

    def send_daily_report(
        self,
        day: str,
        *,
        dry_run: bool = False,
        allow_empty: bool | None = None,
    ) -> dict | None:
        data = daily_data(self.store, self.cfg, day)
        allow = self.cfg.report.send_when_empty if allow_empty is None else allow_empty
        if data["total"] == 0 and not allow:
            log.info("%s 无告警，按配置不推送空日报", day)
            self.store.meta_set(f"daily_sent:{day}", str(time.time()))
            return None

        card = build_daily_card(self.cfg, data)
        if dry_run:
            return {"day": day, "total": data["total"], "card": card}
        if not self.cfg.has_webhook:
            self._warn_no_webhook()
            return None
        send_card(
            self.cfg.feishu.webhook,
            self.cfg.feishu.secret,
            card,
            keyword=self.cfg.feishu.keyword,
        )
        self.store.meta_set(f"daily_sent:{day}", str(time.time()))
        log.info("已推送日报 day=%s 共 %d 次告警", day, data["total"])
        return {"day": day, "total": data["total"], "card": card}

    def maybe_daily_report(self, *, now: float | None = None) -> dict | None:
        now = time.time() if now is None else now
        local = datetime.fromtimestamp(now, self.cfg.tz)
        if local.time() < self.cfg.report.daily_at:
            return None
        report_day = (local.date() - timedelta(days=1)).isoformat()
        if self.store.meta_get(f"daily_sent:{report_day}"):
            return None
        attempt = self.store.meta_get("daily_attempt_at")
        if attempt:
            try:
                if now - float(attempt) < 600:
                    return None
            except ValueError:
                pass
        self.store.meta_set("daily_attempt_at", str(now))
        try:
            return self.send_daily_report(report_day)
        except FeishuError as exc:
            log.error("日报推送失败：%s", exc)
            return None
        except Exception:
            log.exception("日报生成失败")
            return None

    # ---------- 清理 ----------

    def maybe_prune(self, *, now: float | None = None) -> None:
        now = time.time() if now is None else now
        today = datetime.fromtimestamp(now, self.cfg.tz).strftime("%Y-%m-%d")
        if self.store.meta_get("last_prune_day") == today:
            return
        cutoff = now - self.cfg.retention_days * 86400
        removed = self.store.prune(cutoff)
        self.store.meta_set("last_prune_day", today)
        if removed:
            log.info("已清理 %d 条超过 %d 天的记录", removed, self.cfg.retention_days)

    # ---------- 主循环 ----------

    def _warn_no_webhook(self) -> None:
        now = time.time()
        if now - self._last_webhook_warning > 3600:
            log.warning("未配置飞书 webhook，跳过推送（采集与统计仍正常）")
            self._last_webhook_warning = now

    def run_forever(self) -> None:
        def _handle(_signum, _frame):
            self._stop = True

        try:
            signal.signal(signal.SIGTERM, _handle)
            signal.signal(signal.SIGINT, _handle)
        except ValueError:
            pass

        log.info(
            "logwatch 启动：config=%s tz=%s poll=%ss db=%s",
            self.cfg.path,
            self.cfg.timezone,
            self.cfg.poll_interval,
            self.cfg.state_db,
        )
        for source in self.cfg.enabled_sources:
            log.info("  采集来源 %s/%s", source.type, source.name)
        log.info(
            "  每日汇总 %s（前一日） 实时告警=%s",
            self.cfg.report.daily_at.strftime("%H:%M"),
            "开启" if self.cfg.alert.enabled else "关闭",
        )
        if not self.cfg.has_webhook:
            self._warn_no_webhook()

        while not self._stop:
            started = time.monotonic()
            try:
                self.poll_once()
            except Exception:
                log.exception("采集循环异常")
            try:
                self.check_alert()
            except Exception:
                log.exception("实时告警检查异常")
            try:
                self.maybe_daily_report()
            except Exception:
                log.exception("日报检查异常")
            try:
                self.maybe_prune()
            except Exception:
                log.exception("清理异常")

            deadline = started + self.cfg.poll_interval
            while not self._stop:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(0.5, remaining))
        log.info("logwatch 已停止")
