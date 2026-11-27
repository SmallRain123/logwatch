from __future__ import annotations

import re
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

_ISO_PREFIX = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_OFFSET_NO_COLON = re.compile(r"^(.*T.*[0-9])([+-])(\d{2})(\d{2})$")
_DOCKER_LINE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:?\d{2})\s+(.*)$",
    re.S,
)


def get_tz(name: str) -> ZoneInfo:
    """按名称返回时区；无效名称会抛异常，由配置层转换成友好的错误信息。"""
    return ZoneInfo(name)


def parse_iso(value: str) -> datetime | None:
    if not value:
        return None
    s = value.strip().replace(",", ".")
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    m = _OFFSET_NO_COLON.match(s)
    if m:
        s = f"{m.group(1)}{m.group(2)}{m.group(3)}:{m.group(4)}"
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def timestamp_from_prefix(line: str, tz: ZoneInfo) -> float | None:
    """从日志行开头的 ISO 时间戳解析 epoch 秒；解析不到返回 None。"""
    m = _ISO_PREFIX.match(line)
    if not m:
        return None
    dt = parse_iso(m.group(1))
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=tz).timestamp()
    return dt.timestamp()


def split_docker_line(line: str) -> tuple[float | None, str]:
    """拆分 `docker logs --timestamps` 的 `<rfc3339>\t<message>` 行。"""
    m = _DOCKER_LINE.match(line)
    if not m:
        return None, line
    base, frac, offset, message = m.groups()
    frac = (frac or "").ljust(6, "0")[:6]
    if len(offset) == 5:  # +0800 -> +08:00
        offset = f"{offset[:3]}:{offset[3:]}"
    dt = parse_iso(f"{base}.{frac}{offset}")
    if dt is None:
        return None, line
    return dt.timestamp(), message


def day_str(ts: float, tz: ZoneInfo) -> str:
    return datetime.fromtimestamp(ts, tz).strftime("%Y-%m-%d")


def fmt_ts(ts: float | None, tz: ZoneInfo, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    if ts is None:
        return "-"
    return datetime.fromtimestamp(float(ts), tz).strftime(fmt)


def iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def parse_daily_at(value: str) -> tuple[int, int]:
    m = re.fullmatch(r"\s*([01]?\d|2[0-3]):([0-5]\d)\s*", value or "")
    if not m:
        raise ValueError(f"daily_at 需要 HH:MM 格式，收到 {value!r}")
    return int(m.group(1)), int(m.group(2))
