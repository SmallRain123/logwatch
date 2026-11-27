from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from datetime import time as dt_time
from pathlib import Path
from zoneinfo import ZoneInfo

from logwatch.timeutil import parse_daily_at

SEVERITIES = {"CRITICAL", "ERROR", "WARNING", "INFO"}
SOURCE_TYPES = {"file", "journal", "docker"}


class ConfigError(RuntimeError):
    pass


@dataclass(slots=True)
class Rule:
    name: str
    pattern: str
    severity: str = "ERROR"
    enabled: bool = True
    compiled: re.Pattern[str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.severity = self.severity.upper()
        if self.severity not in SEVERITIES:
            raise ConfigError(
                f"规则 {self.name!r} 的 severity={self.severity!r} 无效，可选：{sorted(SEVERITIES)}"
            )
        try:
            self.compiled = re.compile(self.pattern)
        except re.error as exc:
            raise ConfigError(f"规则 {self.name!r} 的正则无效：{exc}") from exc


@dataclass(slots=True)
class Source:
    type: str
    name: str
    enabled: bool = True
    paths: list[str] = field(default_factory=list)
    include: str | None = None
    start_position: str = "end"
    max_bytes_per_poll: int = 4 * 1024 * 1024
    max_line_bytes: int = 64 * 1024
    units: list[str] = field(default_factory=list)
    containers: list[str] = field(default_factory=list)
    initial_lookback_seconds: int = 120
    extra_args: list[str] = field(default_factory=list)
    exclude_identifiers: list[str] = field(default_factory=lambda: ["logwatch"])
    include_re: re.Pattern[str] | None = field(init=False, repr=False, default=None)

    def __post_init__(self) -> None:
        if self.type not in SOURCE_TYPES:
            raise ConfigError(f"来源 {self.name!r} 的 type={self.type!r} 无效，可选：{sorted(SOURCE_TYPES)}")
        if not self.name:
            raise ConfigError("日志来源必须配置 name")
        if self.include:
            try:
                self.include_re = re.compile(self.include)
            except re.error as exc:
                raise ConfigError(f"来源 {self.name!r} 的 include 正则无效：{exc}") from exc
        if self.type == "file" and self.enabled and not self.paths:
            raise ConfigError(f"文件来源 {self.name!r} 需要配置 paths")
        self.start_position = self.start_position.lower()
        if self.start_position not in ("end", "beginning"):
            raise ConfigError(
                f"来源 {self.name!r} 的 start_position 只能是 end 或 beginning"
            )
        if self.max_bytes_per_poll < 1024:
            raise ConfigError(f"来源 {self.name!r} 的 max_bytes_per_poll 至少 1024")
        if self.max_line_bytes < 256:
            raise ConfigError(f"来源 {self.name!r} 的 max_line_bytes 至少 256")


@dataclass(slots=True)
class ReportConfig:
    daily_at: dt_time = dt_time(9, 0)
    top_errors: int = 10
    samples_per_error: int = 2
    send_when_empty: bool = True
    max_card_chars: int = 12000


@dataclass(slots=True)
class AlertConfig:
    enabled: bool = True
    window_seconds: int = 300
    threshold: int = 20
    cooldown_seconds: int = 900


@dataclass(slots=True)
class FeishuConfig:
    webhook: str = ""
    secret: str = ""
    keyword: str = ""

    @property
    def configured(self) -> bool:
        return bool(self.webhook.strip())


@dataclass(slots=True)
class Config:
    path: Path
    timezone: str
    tz: ZoneInfo
    env_file: Path | None = None
    poll_interval: int = 60
    state_db: Path = Path("state/logwatch.db")
    retention_days: int = 30
    report: ReportConfig = field(default_factory=ReportConfig)
    alert: AlertConfig = field(default_factory=AlertConfig)
    feishu: FeishuConfig = field(default_factory=FeishuConfig)
    rules: list[Rule] = field(default_factory=list)
    sources: list[Source] = field(default_factory=list)

    @property
    def enabled_sources(self) -> list[Source]:
        return [s for s in self.sources if s.enabled]

    @property
    def has_webhook(self) -> bool:
        return self.feishu.configured


def default_config_path() -> Path:
    env = os.environ.get("LOGWATCH_CONFIG")
    if env:
        return Path(env).expanduser()
    cwd_cfg = Path.cwd() / "config.toml"
    if cwd_cfg.exists():
        return cwd_cfg
    return Path(__file__).resolve().parent.parent / "config.toml"


def _as_dict(value: object, where: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where} 必须是表（table）")
    return value


def _str(table: dict, key: str, default: str, where: str) -> str:
    value = table.get(key, default)
    if not isinstance(value, str):
        raise ConfigError(f"{where}.{key} 必须是字符串")
    return value


def _req_str(table: dict, key: str, where: str) -> str:
    value = table.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}.{key} 必须是非空字符串")
    return value.strip()


def _int(table: dict, key: str, default: int, where: str) -> int:
    value = table.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where}.{key} 必须是整数")
    return value


def _bool(table: dict, key: str, default: bool, where: str) -> bool:
    value = table.get(key, default)
    if not isinstance(value, bool):
        raise ConfigError(f"{where}.{key} 必须是 true/false")
    return value


def _str_list(table: dict, key: str, default: list[str], where: str) -> list[str]:
    value = table.get(key, default)
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}.{key} 必须是字符串数组")
    return list(value)


def _expand_path(base: Path, raw: str) -> str:
    p = os.path.expandvars(os.path.expanduser(raw))
    if not os.path.isabs(p):
        p = str(base / p)
    return p


_DOTENV_WEBHOOK_KEYS = ("LOGWATCH_FEISHU_WEBHOOK", "FEISHU_WEBHOOK_URL", "FEISHU_WEBHOOK")
_DOTENV_SECRET_KEYS = ("LOGWATCH_FEISHU_SECRET", "FEISHU_BOT_SECRET", "FEISHU_SECRET")
_DOTENV_KEYWORD_KEYS = ("LOGWATCH_FEISHU_KEYWORD", "FEISHU_KEYWORD")


def _read_dotenv(path: Path) -> dict[str, str]:
    """读取简单 KEY=VALUE 形式的 .env（支持 export、引号、行尾注释）。"""
    values: dict[str, str] = {}
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return values
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        value = value.strip()
        if value[:1] in ("'", '"'):
            quote = value[0]
            end = value.find(quote, 1)
            value = value[1:end] if end != -1 else value[1:]
        else:
            comment = value.find(" #")
            if comment != -1:
                value = value[:comment].rstrip()
        values[key] = value
    return values


def _pick_value(keys: tuple[str, ...], dotenv: dict[str, str], fallback: str) -> str:
    for key in keys:
        value = os.environ.get(key)
        if value and value.strip():
            return value.strip()
    for key in keys:
        value = dotenv.get(key)
        if value and value.strip():
            return value.strip()
    return (fallback or "").strip()


def load_config(path: str | os.PathLike | None = None) -> Config:
    cfg_path = Path(path).expanduser() if path else default_config_path()
    cfg_path = cfg_path.resolve()
    try:
        raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"找不到配置文件：{cfg_path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"配置文件 TOML 语法错误：{cfg_path}\n{exc}") from exc
    except OSError as exc:
        raise ConfigError(f"读取配置文件失败：{cfg_path}：{exc}") from exc

    base = cfg_path.parent
    general = _as_dict(raw.get("general"), "general")
    tz_name = _str(general, "timezone", "Asia/Shanghai", "general")
    try:
        tz = ZoneInfo(tz_name)
    except Exception as exc:
        raise ConfigError(f"无效时区 {tz_name!r}，请使用 IANA 时区名，如 Asia/Shanghai") from exc
    poll_interval = _int(general, "poll_interval", 60, "general")
    if poll_interval < 5:
        raise ConfigError("general.poll_interval 不能小于 5 秒")
    retention_days = _int(general, "retention_days", 30, "general")
    if retention_days < 1:
        raise ConfigError("general.retention_days 至少为 1")
    state_db = Path(_expand_path(base, _str(general, "state_db", "state/logwatch.db", "general")))

    report_t = _as_dict(raw.get("report"), "report")
    daily_at_raw = _str(report_t, "daily_at", "09:00", "report")
    try:
        hour, minute = parse_daily_at(daily_at_raw)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    report = ReportConfig(
        daily_at=dt_time(hour, minute),
        top_errors=_int(report_t, "top_errors", 10, "report"),
        samples_per_error=_int(report_t, "samples_per_error", 2, "report"),
        send_when_empty=_bool(report_t, "send_when_empty", True, "report"),
        max_card_chars=_int(report_t, "max_card_chars", 12000, "report"),
    )
    if not 1 <= report.top_errors <= 50:
        raise ConfigError("report.top_errors 取值 1-50")
    if not 0 <= report.samples_per_error <= 10:
        raise ConfigError("report.samples_per_error 取值 0-10")
    if not 2000 <= report.max_card_chars <= 20000:
        raise ConfigError(
            "report.max_card_chars 取值 2000-20000（按 UTF-8 字节，飞书单条上限约 30KB）"
        )

    alert_t = _as_dict(raw.get("alert"), "alert")
    alert = AlertConfig(
        enabled=_bool(alert_t, "enabled", True, "alert"),
        window_seconds=_int(alert_t, "window_seconds", 300, "alert"),
        threshold=_int(alert_t, "threshold", 20, "alert"),
        cooldown_seconds=_int(alert_t, "cooldown_seconds", 900, "alert"),
    )
    if alert.window_seconds < 10:
        raise ConfigError("alert.window_seconds 不能小于 10")
    if alert.threshold < 1:
        raise ConfigError("alert.threshold 至少为 1")
    if alert.cooldown_seconds < 0:
        raise ConfigError("alert.cooldown_seconds 不能为负")

    feishu_t = _as_dict(raw.get("feishu"), "feishu")
    env_file_raw = (
        os.environ.get("LOGWATCH_ENV_FILE", "").strip()
        or _str(feishu_t, "env_file", "", "feishu").strip()
    )
    if env_file_raw:
        env_path = Path(_expand_path(base, env_file_raw))
        if not env_path.is_file():
            raise ConfigError(f"feishu.env_file 不存在：{env_path}")
    else:
        candidate = base / ".env"
        env_path = candidate if candidate.is_file() else None
    dotenv = _read_dotenv(env_path) if env_path else {}

    feishu = FeishuConfig(
        webhook=_pick_value(
            _DOTENV_WEBHOOK_KEYS, dotenv, _str(feishu_t, "webhook", "", "feishu")
        ),
        secret=_pick_value(
            _DOTENV_SECRET_KEYS, dotenv, _str(feishu_t, "secret", "", "feishu")
        ),
        keyword=_pick_value(
            _DOTENV_KEYWORD_KEYS, dotenv, _str(feishu_t, "keyword", "", "feishu")
        ),
    )

    rules_raw = raw.get("rules", [])
    if not isinstance(rules_raw, list) or not rules_raw:
        raise ConfigError("至少需要配置一条 [[rules]]")
    rules: list[Rule] = []
    for i, item in enumerate(rules_raw):
        where = f"rules[{i}]"
        item = _as_dict(item, where)
        rules.append(
            Rule(
                name=_req_str(item, "name", where),
                pattern=_req_str(item, "pattern", where),
                severity=_str(item, "severity", "ERROR", where),
                enabled=_bool(item, "enabled", True, where),
            )
        )
    if not any(rule.enabled for rule in rules):
        raise ConfigError("至少需要一条 enabled=true 的规则")

    sources_raw = raw.get("sources", [])
    if not isinstance(sources_raw, list) or not sources_raw:
        raise ConfigError("至少需要配置一个 [[sources]]")
    sources: list[Source] = []
    seen_names: set[tuple[str, str]] = set()
    for i, item in enumerate(sources_raw):
        where = f"sources[{i}]"
        item = _as_dict(item, where)
        stype = _req_str(item, "type", where).lower()
        name = _str(item, "name", f"{stype}-{i + 1}", where).strip() or f"{stype}-{i + 1}"
        paths = [
            _expand_path(base, p) for p in _str_list(item, "paths", [], where)
        ]
        include_raw = item.get("include")
        if include_raw is not None and not isinstance(include_raw, str):
            raise ConfigError(f"{where}.include 必须是字符串正则")
        source = Source(
            type=stype,
            name=name,
            enabled=_bool(item, "enabled", True, where),
            paths=paths,
            include=include_raw,
            start_position=_str(item, "start_position", "end", where),
            max_bytes_per_poll=_int(item, "max_bytes_per_poll", 4 * 1024 * 1024, where),
            max_line_bytes=_int(item, "max_line_bytes", 64 * 1024, where),
            units=_str_list(item, "units", [], where),
            containers=_str_list(item, "containers", ["*"], where),
            initial_lookback_seconds=_int(item, "initial_lookback_seconds", 120, where),
            extra_args=_str_list(item, "extra_args", [], where),
            exclude_identifiers=_str_list(
                item, "exclude_identifiers", ["logwatch"], where
            ),
        )
        key = (source.type, source.name)
        if key in seen_names:
            raise ConfigError(f"来源 type/name 重复：{source.type}/{source.name}")
        seen_names.add(key)
        sources.append(source)
    if not any(s.enabled for s in sources):
        raise ConfigError("至少需要一个启用的日志来源")

    return Config(
        path=cfg_path,
        timezone=tz_name,
        tz=tz,
        env_file=env_path,
        poll_interval=poll_interval,
        state_db=state_db,
        retention_days=retention_days,
        report=report,
        alert=alert,
        feishu=feishu,
        rules=rules,
        sources=sources,
    )
