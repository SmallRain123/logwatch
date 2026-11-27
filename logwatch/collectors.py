from __future__ import annotations

import glob
import json
import logging
import os
import subprocess
import time
from dataclasses import dataclass, field
from typing import Iterable

from logwatch.config import Config, Rule, Source
from logwatch.rules import match_rules, normalize_message
from logwatch.store import Store
from logwatch.timeutil import (
    iso_utc,
    split_docker_line,
    timestamp_from_prefix,
)
from zoneinfo import ZoneInfo


@dataclass(slots=True)
class Event:
    ts: float
    source: str
    origin: str
    severity: str
    rule: str
    fingerprint: str
    message: str


@dataclass(slots=True)
class PollStats:
    source: str
    files_or_entries: int = 0
    lines_read: int = 0
    matched: int = 0
    warnings: list[str] = field(default_factory=list)


class Collector:
    def __init__(
        self,
        source: Source,
        rules: Iterable[Rule],
        tz: ZoneInfo,
        store: Store,
        logger: logging.Logger | None = None,
    ):
        self.source = source
        self.rules = list(rules)
        self.tz = tz
        self.store = store
        self.log = logger or logging.getLogger("logwatch.collector")
        self._warned: set[str] = set()

    def collect(self) -> tuple[list[Event], PollStats]:
        raise NotImplementedError

    def _warn(self, stats: PollStats, key: str, message: str) -> None:
        if key in self._warned:
            return
        self._warned.add(key)
        stats.warnings.append(message)

    def _make_event(
        self, *, ts: float, origin: str, rule: Rule, text: str, source_label: str | None = None
    ) -> Event:
        return Event(
            ts=ts,
            source=source_label or self.source.name,
            origin=origin,
            severity=rule.severity,
            rule=rule.name,
            fingerprint=normalize_message(text),
            message=text.strip()[:4000],
        )


def _read_new_lines(
    path: str, offset: int, max_bytes: int, max_line_bytes: int
) -> tuple[list[str], int, bool]:
    """从 offset 起读取完整行，返回 (行列表, 新 offset, 是否因上限截断)。"""
    lines: list[str] = []
    consumed = 0
    truncated = False
    with open(path, "rb") as f:
        f.seek(offset)
        while consumed < max_bytes:
            line_start = f.tell()
            raw = f.readline(max_line_bytes + 1)
            if not raw:
                break
            if not raw.endswith(b"\n"):
                if len(raw) > max_line_bytes:
                    # 超长行：丢弃到下一个换行，最多再丢 16MB，避免卡死
                    dropped = len(raw)
                    while dropped < 16 * 1024 * 1024:
                        chunk = f.readline(max_line_bytes)
                        if not chunk:
                            break
                        dropped += len(chunk)
                        if chunk.endswith(b"\n"):
                            break
                    consumed += dropped
                    truncated = True
                    continue
                # 不完整的尾部行：不消费，留给下一轮
                f.seek(line_start)
                break
            text = raw.rstrip(b"\r\n").decode("utf-8", "replace")
            lines.append(text)
            consumed += len(raw)
            if consumed >= max_bytes:
                truncated = True
                break
    return lines, offset + consumed, truncated


class FileCollector(Collector):
    _baseline_done = False

    def _files(self, stats: PollStats) -> list[str]:
        found: list[str] = []
        for pattern in self.source.paths:
            matches = sorted(glob.glob(pattern))
            if not matches and not any(ch in pattern for ch in "*?["):
                self._warn(stats, f"missing:{pattern}", f"日志文件不存在：{pattern}")
            for path in matches:
                if os.path.isfile(path) and path not in found:
                    found.append(path)
        return found

    def collect(self) -> tuple[list[Event], PollStats]:
        stats = PollStats(source=self.source.name)
        events: list[Event] = []
        files = self._files(stats)
        stats.files_or_entries = len(files)
        collected_at = time.time()

        for path in files:
            try:
                st = os.stat(path)
            except OSError as exc:
                self._warn(stats, f"stat:{path}", f"无法访问 {path}：{exc}")
                continue
            key = f"file:{path}"
            rec = self.store.get_offset(key)
            offset = int(rec["offset"] or 0) if rec else 0
            if rec is None:
                # 启动基线：已有文件默认只跟新内容，避免回灌历史大日志；
                # 启动之后新出现的文件则从头读，避免漏掉它的首批日志。
                if self.source.start_position == "beginning":
                    offset = 0
                elif not self._baseline_done:
                    offset = st.st_size
                    self.store.upsert_offset(key, inode=st.st_ino, offset=offset)
                    continue
                else:
                    offset = 0
            elif rec.get("inode") != st.st_ino or st.st_size < offset:
                # 轮转 / 被截断：从头读
                offset = 0
            try:
                lines, new_offset, truncated = _read_new_lines(
                    path,
                    offset,
                    self.source.max_bytes_per_poll,
                    self.source.max_line_bytes,
                )
            except OSError as exc:
                self._warn(stats, f"read:{path}", f"读取失败 {path}：{exc}")
                continue
            self.store.upsert_offset(key, inode=st.st_ino, offset=new_offset)
            stats.lines_read += len(lines)
            if truncated:
                self._warn(
                    stats,
                    f"limit:{path}",
                    f"{path} 本轮达到读取上限，剩余内容下一轮继续",
                )
            for line in lines:
                if not line.strip():
                    continue
                if self.source.include_re and not self.source.include_re.search(line):
                    continue
                rule = match_rules(line, self.rules)
                if rule is None:
                    continue
                ts = timestamp_from_prefix(line, self.tz)
                if ts is None:
                    ts = collected_at
                events.append(
                    self._make_event(ts=ts, origin=path, rule=rule, text=line)
                )
                stats.matched += 1
        self._baseline_done = True
        return events, stats


def _journal_message(obj: dict) -> str:
    message = obj.get("MESSAGE")
    if isinstance(message, list):
        try:
            return bytes(int(x) for x in message).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return str(message)
    return "" if message is None else str(message)


class JournalCollector(Collector):
    def collect(self) -> tuple[list[Event], PollStats]:
        stats = PollStats(source=self.source.name)
        events: list[Event] = []
        key = f"journal:{self.source.name}"
        rec = self.store.get_offset(key)
        marker = (rec or {}).get("marker") or ""

        cmd = [
            "journalctl",
            "--no-pager",
            "-q",
            "-o",
            "json",
            "--output-fields=__CURSOR,__REALTIME_TIMESTAMP,MESSAGE,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER",
        ]
        if marker.startswith("cursor:"):
            cmd.append(f"--after-cursor={marker[len('cursor:'):]}")
        else:
            lookback = max(0, self.source.initial_lookback_seconds)
            cmd.append(f"--since={iso_utc(time.time() - lookback)}")
        for unit in self.source.units:
            cmd += ["-u", unit]
        cmd += self.source.extra_args

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
        except FileNotFoundError:
            self._warn(stats, "journalctl-missing", "找不到 journalctl 命令")
            return events, stats
        except subprocess.TimeoutExpired:
            self._warn(stats, "journalctl-timeout", "journalctl 执行超时（60s）")
            return events, stats
        except OSError as exc:
            self._warn(stats, "journalctl-os", f"执行 journalctl 失败：{exc}")
            return events, stats

        stderr = (proc.stderr or "").strip()
        if proc.returncode != 0:
            low = stderr.lower()
            if marker and ("seek" in low or "cursor" in low):
                self.store.clear_offset(key)
                self._warn(stats, "journal-cursor", f"journal 游标失效，已重置：{stderr[:200]}")
                return events, stats
            self._warn(
                stats,
                "journal-rc",
                f"journalctl 退出码 {proc.returncode}：{stderr[:300]}",
            )
            if not (proc.stdout or "").strip():
                return events, stats

        last_cursor = None
        now = time.time()
        for line in (proc.stdout or "").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            cursor = obj.get("__CURSOR")
            if cursor:
                last_cursor = cursor
            message = _journal_message(obj)
            if not message.strip():
                continue
            unit = str(obj.get("_SYSTEMD_UNIT") or "")
            ident = str(obj.get("SYSLOG_IDENTIFIER") or "")
            if ident in self.source.exclude_identifiers or unit in self.source.exclude_identifiers:
                continue
            stats.lines_read += 1
            rule = match_rules(message, self.rules)
            if rule is None:
                continue
            try:
                ts = int(obj.get("__REALTIME_TIMESTAMP") or 0) / 1_000_000
            except (TypeError, ValueError):
                ts = now
            if ts <= 0:
                ts = now
            events.append(
                self._make_event(
                    ts=ts,
                    origin=unit or ident or "journal",
                    rule=rule,
                    text=message,
                )
            )
            stats.matched += 1

        if last_cursor:
            self.store.upsert_offset(key, marker="cursor:" + str(last_cursor))
        return events, stats


class DockerCollector(Collector):
    def _containers(self, stats: PollStats) -> list[str]:
        configured = self.source.containers
        if configured and configured != ["*"]:
            return list(configured)
        try:
            proc = subprocess.run(
                ["docker", "ps", "--format", "{{.Names}}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
        except FileNotFoundError:
            self._warn(stats, "docker-missing", "找不到 docker 命令")
            return []
        except (subprocess.TimeoutExpired, OSError) as exc:
            self._warn(stats, "docker-ps", f"docker ps 失败：{exc}")
            return []
        if proc.returncode != 0:
            self._warn(
                stats,
                "docker-ps-rc",
                f"docker ps 退出码 {proc.returncode}：{(proc.stderr or '').strip()[:300]}",
            )
            return []
        return [name.strip() for name in proc.stdout.splitlines() if name.strip()]

    def collect(self) -> tuple[list[Event], PollStats]:
        stats = PollStats(source=self.source.name)
        events: list[Event] = []
        containers = self._containers(stats)
        stats.files_or_entries = len(containers)
        now = time.time()

        for name in containers:
            key = f"docker:{self.source.name}:{name}"
            rec = self.store.get_offset(key)
            marker = ((rec or {}).get("marker") or "").strip()
            lookback = max(0, self.source.initial_lookback_seconds)
            since = marker or iso_utc(now - lookback)
            cmd = [
                "docker",
                "logs",
                "--since",
                since,
                "--timestamps",
                *self.source.extra_args,
                name,
            ]
            try:
                proc = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=120,
                )
            except subprocess.TimeoutExpired:
                self._warn(stats, f"docker-timeout:{name}", f"docker logs {name} 执行超时")
                continue
            except OSError as exc:
                self._warn(stats, f"docker-exec:{name}", f"docker logs {name} 失败：{exc}")
                continue
            if proc.returncode != 0:
                tail = (proc.stdout or "").strip()[-300:]
                self._warn(
                    stats,
                    f"docker-rc:{name}",
                    f"docker logs {name} 退出码 {proc.returncode}：{tail}",
                )
                continue

            source_label = f"{self.source.name}/{name}"
            last_ts: float | None = None
            for line in (proc.stdout or "").splitlines():
                if not line.strip():
                    continue
                ts, text = split_docker_line(line)
                if ts is None:
                    ts = now
                    text = line
                else:
                    last_ts = ts if last_ts is None else max(last_ts, ts)
                stats.lines_read += 1
                rule = match_rules(text, self.rules)
                if rule is None:
                    continue
                events.append(
                    self._make_event(
                        ts=ts,
                        origin=name,
                        rule=rule,
                        text=text,
                        source_label=source_label,
                    )
                )
                stats.matched += 1

            next_marker = (
                iso_utc(last_ts + 0.000001) if last_ts is not None else iso_utc(time.time())
            )
            self.store.upsert_offset(key, marker=next_marker)
        return events, stats


def build_collectors(
    cfg: Config, store: Store, logger: logging.Logger | None = None
) -> list[Collector]:
    collectors: list[Collector] = []
    for source in cfg.enabled_sources:
        if source.type == "file":
            collectors.append(FileCollector(source, cfg.rules, cfg.tz, store, logger))
        elif source.type == "journal":
            collectors.append(JournalCollector(source, cfg.rules, cfg.tz, store, logger))
        elif source.type == "docker":
            collectors.append(DockerCollector(source, cfg.rules, cfg.tz, store, logger))
    return collectors
