from __future__ import annotations

import re
from typing import Iterable

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{16,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_NUM_RE = re.compile(r"(?<![\w.])\d+(?:\.\d+)?(?![\w.])")
_TS_PREFIX_RE = re.compile(
    r"^\s*(?:"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|\[[^\]]{1,64}\]"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r")\s*"
)
_WS_RE = re.compile(r"\s+")


def normalize_message(text: str, limit: int = 300) -> str:
    """把同类错误归一成同一个指纹：去时间戳/数字/UUID/IP/ANSI，压缩空白。"""
    s = ANSI_RE.sub("", str(text))
    s = _TS_PREFIX_RE.sub("", s)
    s = _UUID_RE.sub("{uuid}", s)
    s = _IPV4_RE.sub("{ip}", s)
    s = _HEX_RE.sub("{hex}", s)
    s = _NUM_RE.sub("{n}", s)
    s = _WS_RE.sub(" ", s).strip()
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


def match_rules(text: str, rules: Iterable) -> object | None:
    """按配置顺序返回第一条命中的规则。"""
    for rule in rules:
        if getattr(rule, "enabled", True) and rule.compiled.search(text):
            return rule
    return None


def safe_text(text: str, limit: int = 300) -> str:
    """清理要放进飞书卡片的文本，避免反引号/尖括号破坏排版或触发 @。"""
    s = ANSI_RE.sub("", str(text))
    s = "".join(ch if ch == "\n" or ch.isprintable() else " " for ch in s)
    s = s.replace("`", "'").replace("<", "‹").replace(">", "›")
    s = _WS_RE.sub(" ", s).strip()
    if len(s) > limit:
        s = s[: max(0, limit - 1)] + "…"
    return s
