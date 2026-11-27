from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import tempfile
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from logwatch.collectors import DockerCollector, FileCollector, JournalCollector
from logwatch.config import ConfigError, Rule, Source, load_config
from logwatch.feishu import build_payload, sign
from logwatch.report import (
    _top_md,
    build_alert_card,
    build_daily_card,
    build_test_card,
    daily_data,
    window_data,
)
from logwatch.rules import match_rules, normalize_message, safe_text
from logwatch.runner import Runner
from logwatch.store import Store
from logwatch.timeutil import (
    day_str,
    get_tz,
    parse_iso,
    split_docker_line,
    timestamp_from_prefix,
)

UTC = get_tz("UTC")
DAY = "2026-01-02"
TS = 1767225600.0  # 2026-01-01T00:00:00Z

CONFIG_TEMPLATE = """
[general]
poll_interval = 30
timezone = "UTC"
state_db = "state/test.db"
retention_days = 7

[report]
daily_at = "09:00"
top_errors = 3
samples_per_error = 1
send_when_empty = true
max_card_chars = 12000

[alert]
enabled = true
window_seconds = 300
threshold = 2
cooldown_seconds = 60

[feishu]
webhook = ""
secret = ""
keyword = ""

[[rules]]
name = "critical"
pattern = '(?i)\\b(fatal|panic)\\b'
severity = "CRITICAL"

[[rules]]
name = "error"
pattern = '(?i)\\berror\\b'
severity = "ERROR"

[[sources]]
type = "file"
name = "app"
start_position = "beginning"
paths = ["logs/*.log"]
"""


def write_config(tmp: Path, text: str = CONFIG_TEMPLATE) -> Path:
    path = tmp / "config.toml"
    path.write_text(text, encoding="utf-8")
    return path


def event(
    ts: float,
    *,
    day: str = DAY,
    source: str = "app",
    severity: str = "ERROR",
    rule: str = "error",
    fingerprint: str = "fp",
    message: str = "boom",
    origin: str = "/var/log/app.log",
) -> dict:
    return {
        "day": day,
        "ts": ts,
        "collected_at": ts,
        "source": source,
        "origin": origin,
        "severity": severity,
        "rule": rule,
        "fingerprint": fingerprint,
        "message": message,
    }


class RulesTest(unittest.TestCase):
    def test_match_order_and_disabled(self) -> None:
        rules = [
            Rule("critical", r"(?i)\bfatal\b", "CRITICAL"),
            Rule("error", r"(?i)\berror\b", "ERROR"),
            Rule("warn", r"(?i)\bwarn\b", "WARNING", enabled=False),
        ]
        self.assertEqual(match_rules("FATAL error", rules).name, "critical")
        self.assertEqual(match_rules("just an error", rules).name, "error")
        self.assertIsNone(match_rules("warning only", rules))

    def test_normalize_message(self) -> None:
        raw = (
            "2026-01-01T00:00:00Z ERROR user=123 ip=10.0.0.7 "
            "uuid=123e4567-e89b-12d3-a456-426614174000 code=500"
        )
        norm = normalize_message(raw)
        self.assertTrue(norm.startswith("ERROR user={n}"))
        self.assertIn("{ip}", norm)
        self.assertIn("{uuid}", norm)
        self.assertNotIn("123", norm)
        self.assertNotIn("10.0.0.7", norm)

    def test_safe_text(self) -> None:
        self.assertEqual(safe_text("a`b<c>d\n e"), "a'b‹c›d e")
        self.assertTrue(safe_text("x" * 50, limit=10).endswith("…"))

    def test_invalid_rule(self) -> None:
        with self.assertRaises(ConfigError):
            Rule("bad", "(", "ERROR")
        with self.assertRaises(ConfigError):
            Rule("bad", "x", "NOPE")


class TimeTest(unittest.TestCase):
    def test_parse_iso(self) -> None:
        self.assertEqual(
            parse_iso("2026-01-01T00:00:00Z").timestamp(), TS
        )
        self.assertEqual(parse_iso("2026-01-01T08:00:00+08:00").timestamp(), TS)
        self.assertEqual(parse_iso("2026-01-01T08:00:00+0800").timestamp(), TS)
        self.assertIsNone(parse_iso("not-a-time"))

    def test_prefix_and_day(self) -> None:
        self.assertEqual(timestamp_from_prefix("2026-01-01T00:00:00Z ERROR x", UTC), TS)
        self.assertEqual(
            timestamp_from_prefix("2026-01-01 08:00:00 ERROR x", get_tz("Asia/Shanghai")),
            TS,
        )
        self.assertIsNone(timestamp_from_prefix("ERROR x", UTC))
        self.assertEqual(day_str(TS, UTC), "2026-01-01")

    def test_docker_line(self) -> None:
        ts, msg = split_docker_line("2026-01-01T00:00:00.123456789Z ERROR boom")
        self.assertAlmostEqual(ts, TS + 0.123456, places=6)
        self.assertEqual(msg, "ERROR boom")
        ts2, msg2 = split_docker_line("plain line")
        self.assertIsNone(ts2)
        self.assertEqual(msg2, "plain line")


class ConfigTest(unittest.TestCase):
    def test_load_config_with_env_webhook(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            path = write_config(tmp)
            with mock.patch.dict(
                os.environ, {"LOGWATCH_FEISHU_WEBHOOK": "https://example.com/hook"}
            ):
                cfg = load_config(path)
            self.assertEqual(cfg.timezone, "UTC")
            self.assertEqual(cfg.poll_interval, 30)
            self.assertEqual(cfg.state_db, (tmp / "state/test.db").resolve())
            self.assertEqual(cfg.sources[0].paths, [str(tmp / "logs/*.log")])
            self.assertTrue(cfg.has_webhook)
            self.assertEqual(cfg.rules[0].severity, "CRITICAL")
            self.assertEqual(len(cfg.enabled_sources), 1)

    def test_invalid_timezone_and_regex(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bad_tz = write_config(
                tmp, CONFIG_TEMPLATE.replace('timezone = "UTC"', 'timezone = "Nowhere/X"')
            )
            with self.assertRaises(ConfigError):
                load_config(bad_tz)
            bad_re = write_config(
                tmp,
                CONFIG_TEMPLATE.replace(
                    "pattern = '(?i)\\b(fatal|panic)\\b'", "pattern = '('"
                ),
            )
            with self.assertRaises(ConfigError):
                load_config(bad_re)


class DotenvTest(unittest.TestCase):
    def test_dotenv_auto_load_and_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            path = write_config(tmp)
            (tmp / ".env").write_text(
                'export FEISHU_WEBHOOK_URL="https://example.com/from-dotenv"\n'
                "FEISHU_BOT_SECRET='sec-from-dotenv'  # 行尾注释\n"
                "FEISHU_KEYWORD=告警\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {}, clear=True):
                cfg = load_config(path)
            self.assertEqual(cfg.feishu.webhook, "https://example.com/from-dotenv")
            self.assertEqual(cfg.feishu.secret, "sec-from-dotenv")
            self.assertEqual(cfg.feishu.keyword, "告警")
            self.assertIsNotNone(cfg.env_file)
            self.assertEqual(Path(cfg.env_file).name, ".env")

    def test_process_env_overrides_dotenv(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            path = write_config(tmp)
            (tmp / ".env").write_text(
                "FEISHU_WEBHOOK_URL=https://example.com/from-dotenv\n",
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {"LOGWATCH_FEISHU_WEBHOOK": "https://example.com/from-env"},
                clear=True,
            ):
                cfg = load_config(path)
            self.assertEqual(cfg.feishu.webhook, "https://example.com/from-env")

    def test_explicit_env_file_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "secrets").mkdir()
            (tmp / "secrets" / "bot.env").write_text(
                "FEISHU_WEBHOOK_URL=https://example.com/explicit\n"
                "FEISHU_BOT_SECRET=explicit-secret\n",
                encoding="utf-8",
            )
            text = CONFIG_TEMPLATE.replace(
                '[feishu]\nwebhook = ""',
                '[feishu]\nenv_file = "secrets/bot.env"\nwebhook = ""',
            )
            path = write_config(tmp, text)
            with mock.patch.dict(os.environ, {}, clear=True):
                cfg = load_config(path)
            self.assertEqual(cfg.feishu.webhook, "https://example.com/explicit")
            self.assertEqual(cfg.feishu.secret, "explicit-secret")
            self.assertEqual(Path(cfg.env_file), tmp / "secrets" / "bot.env")

            missing = write_config(
                tmp,
                text.replace(
                    'env_file = "secrets/bot.env"', 'env_file = "secrets/nope.env"'
                ),
            )
            with mock.patch.dict(os.environ, {}, clear=True):
                with self.assertRaises(ConfigError):
                    load_config(missing)


class StoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "state" / "test.db")

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_summary_top_samples(self) -> None:
        self.store.add_events(
            [
                event(TS, fingerprint="a", message="first a"),
                event(TS + 1, fingerprint="a", message="second a"),
                event(TS + 2, fingerprint="b", message="only b", source="svc"),
            ]
        )
        summary = self.store.summary(DAY)
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["by_source"][0]["source"], "app")
        self.assertEqual(self.store.distinct_fingerprints(DAY), 2)

        top = self.store.top_fingerprints(DAY, 10)
        self.assertEqual(top[0]["fingerprint"], "a")
        self.assertEqual(top[0]["count"], 2)
        self.assertEqual(top[0]["severity"], "ERROR")
        self.assertEqual(top[1]["fingerprint"], "b")

        samples = self.store.samples(DAY, "a", 5)
        self.assertEqual(samples[0]["ts"], TS + 1)
        self.assertEqual(self.store.count_between(TS + 1, TS + 2), 2)
        self.assertEqual(self.store.distinct_fingerprints_between(TS + 1, TS + 2), 2)

    def test_offsets_meta_prune(self) -> None:
        self.store.upsert_offset("file:x", inode=7, offset=10)
        self.store.upsert_offset("file:x", offset=20)
        rec = self.store.get_offset("file:x")
        self.assertEqual(rec["inode"], 7)
        self.assertEqual(rec["offset"], 20)
        self.store.clear_offset("file:x")
        self.assertIsNone(self.store.get_offset("file:x"))

        self.store.meta_set("k", "v1")
        self.store.meta_set("k", "v2")
        self.assertEqual(self.store.meta_get("k"), "v2")

        self.store.add_events([event(TS), event(TS + 100, day="2026-01-03")])
        self.assertEqual(self.store.prune(TS + 50), 1)
        self.assertEqual(self.store.count_day(DAY), 0)

    def test_empty_summary(self) -> None:
        summary = self.store.summary("1999-01-01")
        self.assertEqual(summary["total"], 0)
        self.assertIsNone(summary["first_ts"])
        self.assertEqual(self.store.top_fingerprints("1999-01-01", 10), [])


class FileCollectorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.log = self.dir / "app.log"
        self.store = Store(self.dir / "state.db")
        self.logger = logging.getLogger("test.file")

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def collector(
        self, include: str | None = None, start_position: str = "beginning"
    ) -> FileCollector:
        source = Source(
            type="file",
            name="app",
            paths=[str(self.dir / "*.log")],
            include=include,
            start_position=start_position,
        )
        return FileCollector(
            source,
            [Rule("error", r"(?i)\berror\b", "ERROR")],
            UTC,
            self.store,
            self.logger,
        )

    def test_incremental_append_and_truncate(self) -> None:
        self.log.write_text(
            "2026-01-01T00:00:00Z ERROR first 123\n"
            "2026-01-01T00:00:01Z INFO ok\n"
            "2026-01-01T00:00:02Z ERROR second 456\n",
            encoding="utf-8",
        )
        events, stats = self.collector().collect()
        self.assertEqual(len(events), 2)
        self.assertEqual(stats.lines_read, 3)
        self.assertEqual(stats.matched, 2)
        self.assertEqual(events[0].ts, TS)
        self.assertIn("{n}", events[0].fingerprint)

        events, _ = self.collector().collect()
        self.assertEqual(events, [])

        with self.log.open("a", encoding="utf-8") as fh:
            fh.write("2026-01-01T00:00:03Z ERROR third 789\n")
        events, _ = self.collector().collect()
        self.assertEqual(len(events), 1)

        # 文件被截断/重建（轮转）：offset 应回到 0
        self.log.write_text("2026-01-01T00:00:04Z ERROR after rotate\n", encoding="utf-8")
        events, _ = self.collector().collect()
        self.assertEqual(len(events), 1)
        self.assertIn("after rotate", events[0].message)

    def test_default_start_position_end_skips_existing(self) -> None:
        self.log.write_text("2026-01-01T00:00:00Z ERROR old\n", encoding="utf-8")
        events, _ = self.collector(start_position="end").collect()
        self.assertEqual(events, [])
        with self.log.open("a", encoding="utf-8") as fh:
            fh.write("2026-01-01T00:00:01Z ERROR new\n")
        events, _ = self.collector(start_position="end").collect()
        self.assertEqual(len(events), 1)
        self.assertIn("new", events[0].message)

    def test_new_file_after_startup_reads_from_beginning(self) -> None:
        collector = self.collector(start_position="end")
        events, _ = collector.collect()          # 无文件，建立启动基线
        self.assertEqual(events, [])
        self.log.write_text(
            "2026-01-01T00:00:00Z ERROR created later\n", encoding="utf-8"
        )
        events, _ = collector.collect()
        self.assertEqual(len(events), 1)
        self.assertIn("created later", events[0].message)

    def test_partial_line_waits_for_newline(self) -> None:
        self.log.write_text("2026-01-01T00:00:00Z ERROR partial", encoding="utf-8")
        events, _ = self.collector().collect()
        self.assertEqual(events, [])
        with self.log.open("a", encoding="utf-8") as fh:
            fh.write(" line\n")
        events, _ = self.collector().collect()
        self.assertEqual(len(events), 1)
        self.assertIn("partial line", events[0].message)

    def test_include_filter(self) -> None:
        self.log.write_text(
            "[stderr] ERROR important\n[stdout] ERROR ignored\n", encoding="utf-8"
        )
        events, _ = self.collector(include=r"\[stderr\]").collect()
        self.assertEqual(len(events), 1)
        self.assertIn("important", events[0].message)


class JournalCollectorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "state.db")
        self.source = Source(type="journal", name="journal", units=[], exclude_identifiers=["logwatch"])

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_cursor_advances(self) -> None:
        calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if len(calls) == 1:
                stdout = json.dumps(
                    {
                        "__CURSOR": "c1",
                        "__REALTIME_TIMESTAMP": str(int(TS * 1_000_000)),
                        "MESSAGE": "ERROR boom",
                        "_SYSTEMD_UNIT": "app.service",
                        "SYSLOG_IDENTIFIER": "app",
                    }
                )
            else:
                stdout = json.dumps(
                    {
                        "__CURSOR": "c2",
                        "__REALTIME_TIMESTAMP": str(int((TS + 1) * 1_000_000)),
                        "MESSAGE": "everything fine",
                        "_SYSTEMD_UNIT": "app.service",
                        "SYSLOG_IDENTIFIER": "app",
                    }
                )
            return types.SimpleNamespace(returncode=0, stdout=stdout + "\n", stderr="")

        with mock.patch("logwatch.collectors.subprocess.run", side_effect=fake_run):
            collector = JournalCollector(
                self.source,
                [Rule("error", r"(?i)\berror\b", "ERROR")],
                UTC,
                self.store,
                logging.getLogger("test.journal"),
            )
            events, _ = collector.collect()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].ts, TS)
            self.assertEqual(events[0].origin, "app.service")
            self.assertEqual(
                self.store.get_offset("journal:journal")["marker"], "cursor:c1"
            )

            events2, _ = collector.collect()
            self.assertEqual(events2, [])
            self.assertTrue(any("--after-cursor=c1" in arg for arg in calls[1]))
            self.assertEqual(
                self.store.get_offset("journal:journal")["marker"], "cursor:c2"
            )


class DockerCollectorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "state.db")
        self.source = Source(type="docker", name="docker", containers=["*"])

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_collects_and_marks(self) -> None:
        def fake_run(cmd, **kwargs):
            if cmd[1] == "ps":
                return types.SimpleNamespace(returncode=0, stdout="web\n", stderr="")
            return types.SimpleNamespace(
                returncode=0,
                stdout=(
                    "2026-01-01T00:00:00.000001000Z ERROR db down\n"
                    "2026-01-01T00:00:01.000001000Z INFO ok\n"
                ),
                stderr="",
            )

        with mock.patch("logwatch.collectors.subprocess.run", side_effect=fake_run):
            collector = DockerCollector(
                self.source,
                [Rule("error", r"(?i)\berror\b", "ERROR")],
                UTC,
                self.store,
                logging.getLogger("test.docker"),
            )
            events, stats = collector.collect()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].source, "docker/web")
        self.assertEqual(events[0].origin, "web")
        self.assertIn("db down", events[0].message)
        marker = self.store.get_offset("docker:docker:web")["marker"]
        self.assertTrue(marker.startswith("2026-01-01T00:00:01"))


class ReportTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.cfg = load_config(write_config(self.dir))
        self.store = Store(self.cfg.state_db)
        self.store.add_events(
            [
                event(TS, fingerprint="Connection refused", message="Connection refused db:5432"),
                event(TS + 10, fingerprint="Connection refused", message="Connection refused db:5432"),
                event(
                    TS + 20,
                    fingerprint="Disk full <x>",
                    message="ERROR disk full on /dev/sda1",
                    severity="CRITICAL",
                    rule="critical",
                    source="svc",
                ),
            ]
        )

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_daily_card_contains_details(self) -> None:
        data = daily_data(self.store, self.cfg, DAY)
        self.assertEqual(data["total"], 3)
        self.assertEqual(data["distinct_types"], 2)
        card = build_daily_card(self.cfg, data)
        self.assertEqual(card["header"]["template"], "red")
        text = json.dumps(card, ensure_ascii=False)
        self.assertIn(DAY, text)
        self.assertIn("共 3 次告警", text)
        self.assertIn("按来源", text)
        self.assertIn("Connection refused", text)
        self.assertIn("svc", text)

    def test_empty_day_card(self) -> None:
        data = daily_data(self.store, self.cfg, "2026-01-09")
        card = build_daily_card(self.cfg, data)
        self.assertEqual(card["header"]["template"], "green")
        text = json.dumps(card, ensure_ascii=False)
        self.assertIn("未发现错误告警", text)

    def test_budget_trimming(self) -> None:
        data = daily_data(self.store, self.cfg, DAY)
        md = _top_md(self.cfg, data, 150)
        self.assertLessEqual(len(md.encode("utf-8")), 520)
        self.assertIn("…", md)

    def test_alert_card(self) -> None:
        data = window_data(self.store, self.cfg, TS - 10, TS + 30)
        card = build_alert_card(self.cfg, data, 300, 2)
        text = json.dumps(card, ensure_ascii=False)
        self.assertIn("近 5 分钟", text)
        self.assertIn("阈值 2", text)

    def test_test_card(self) -> None:
        text = json.dumps(build_test_card(self.cfg), ensure_ascii=False)
        self.assertIn("Logwatch 测试消息", text)
        self.assertIn("app", text)


class RunnerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        text = CONFIG_TEMPLATE.replace(
            'webhook = ""', 'webhook = "https://example.com/hook"'
        )
        self.cfg = load_config(write_config(self.dir, text))
        self.runner = Runner(self.cfg)

    def tearDown(self) -> None:
        self.runner.close()
        self.tmp.cleanup()

    def test_alert_threshold_and_cooldown(self) -> None:
        now = datetime(2026, 11, 27, 10, 0, tzinfo=timezone.utc).timestamp()
        self.runner.store.add_events(
            [
                event(now - 10, day="2026-11-27", fingerprint="a"),
                event(now - 20, day="2026-11-27", fingerprint="b"),
            ]
        )
        with mock.patch("logwatch.runner.send_card") as send:
            card = self.runner.check_alert(now=now)
            self.assertIsNotNone(card)
            self.assertEqual(send.call_count, 1)

            # 冷却期内不重复推送
            self.assertIsNone(self.runner.check_alert(now=now + 1))
            self.assertEqual(send.call_count, 1)

            # --force 可忽略冷却
            self.assertIsNotNone(self.runner.check_alert(now=now + 2, force=True))
            self.assertEqual(send.call_count, 2)

        with mock.patch("logwatch.runner.send_card") as send2:
            self.assertIsNone(self.runner.check_alert(now=now + 100000))
            send2.assert_not_called()

    def test_daily_report_schedule_and_dedupe(self) -> None:
        now = datetime(2026, 11, 27, 10, 0, tzinfo=timezone.utc).timestamp()
        yesterday_ts = datetime(
            2026, 11, 26, 12, 0, tzinfo=timezone.utc
        ).timestamp()
        self.runner.store.add_events(
            [event(yesterday_ts, day="2026-11-26", fingerprint="daily")]
        )
        before_at = datetime(2026, 11, 28, 8, 0, tzinfo=timezone.utc).timestamp()
        with mock.patch("logwatch.runner.send_card") as send:
            self.assertIsNone(self.runner.maybe_daily_report(now=before_at))
            self.assertEqual(send.call_count, 0)

            result = self.runner.maybe_daily_report(now=now)
            self.assertIsNotNone(result)
            self.assertEqual(result["day"], "2026-11-26")
            self.assertEqual(send.call_count, 1)
            self.assertTrue(self.runner.store.meta_get("daily_sent:2026-11-26"))

            # 同一天再次检查不重复推送
            self.assertIsNone(self.runner.maybe_daily_report(now=now + 60))
            self.assertEqual(send.call_count, 1)

    def test_daily_dry_run_does_not_mark_sent(self) -> None:
        result = self.runner.send_daily_report("2026-11-26", dry_run=True)
        self.assertEqual(result["day"], "2026-11-26")
        self.assertIsNone(self.runner.store.meta_get("daily_sent:2026-11-26"))


class FeishuTest(unittest.TestCase):
    def test_sign_matches_docs(self) -> None:
        timestamp = "1700000000"
        expected = base64.b64encode(
            hmac.new(
                f"{timestamp}\nsecret".encode(), b"", digestmod=hashlib.sha256
            ).digest()
        ).decode()
        self.assertEqual(sign("secret", timestamp), expected)

    def test_payload_adds_sign_keyword_and_does_not_mutate(self) -> None:
        card = {"elements": [{"tag": "div"}]}
        payload = build_payload(card, secret="s", keyword="kw")
        self.assertIn("sign", payload)
        self.assertIn("timestamp", payload)
        self.assertEqual(
            payload["card"]["elements"][-1]["elements"][0]["content"], "关键词：kw"
        )
        self.assertEqual(card, {"elements": [{"tag": "div"}]})


if __name__ == "__main__":
    unittest.main()
