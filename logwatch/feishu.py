from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import logging
import time
import urllib.error
import urllib.request

log = logging.getLogger("logwatch.feishu")


class FeishuError(RuntimeError):
    pass


def sign(secret: str, timestamp: str) -> str:
    """飞书自定义机器人签名：以 `timestamp\\nsecret` 为 key 对空串做 HMAC-SHA256。"""
    string_to_sign = f"{timestamp}\n{secret}"
    digest = hmac.new(
        string_to_sign.encode("utf-8"), b"", digestmod=hashlib.sha256
    ).digest()
    return base64.b64encode(digest).decode("utf-8")


def build_payload(card: dict, secret: str = "", keyword: str = "") -> dict:
    card = copy.deepcopy(card)
    if keyword:
        card.setdefault("elements", []).append(
            {"tag": "note", "elements": [{"tag": "plain_text", "content": f"关键词：{keyword}"}]}
        )
    payload: dict = {"msg_type": "interactive", "card": card}
    if secret:
        timestamp = str(int(time.time()))
        payload["timestamp"] = timestamp
        payload["sign"] = sign(secret, timestamp)
    return payload


def send_card(
    webhook: str,
    secret: str,
    card: dict,
    *,
    keyword: str = "",
    dry_run: bool = False,
    timeout: float = 10.0,
) -> dict:
    payload = build_payload(card, secret=secret, keyword=keyword)
    if dry_run:
        return payload
    if not webhook.strip():
        raise FeishuError(
            "未配置飞书 webhook。请在 config.toml 的 [feishu].webhook 填写，"
            "或设置环境变量 LOGWATCH_FEISHU_WEBHOOK。"
        )

    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json; charset=utf-8"}
    last_error: Exception | None = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(
                webhook.strip(), data=data, headers=headers, method="POST"
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", "replace")
            if not body.strip():
                return {}
            result = json.loads(body)
            code = result.get("code", result.get("StatusCode", 0))
            if code not in (0, "0"):
                raise FeishuError(
                    f"飞书机器人返回错误：code={code} "
                    f"msg={result.get('msg') or result.get('StatusMessage')}"
                )
            log.info("飞书推送成功")
            return result
        except FeishuError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            last_error = exc
            if attempt < 2:
                time.sleep(1 + attempt)
    raise FeishuError(f"飞书推送失败（已重试 3 次）：{last_error}") from last_error
