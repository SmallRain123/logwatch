from __future__ import annotations

import argparse
import glob
import grp
import json
import logging
import os
import sys
from datetime import date, datetime, timedelta

from logwatch import __version__
from logwatch.config import Config, ConfigError, load_config
from logwatch.feishu import FeishuError, send_card
from logwatch.report import build_test_card
from logwatch.runner import Runner
from logwatch.store import Store

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def _setup_logging(level: str) -> None:
    numeric = getattr(logging, level.upper(), None)
    if not isinstance(numeric, int):
        numeric = logging.INFO
    logging.basicConfig(
        level=numeric, format=LOG_FORMAT, datefmt="%Y-%m-%d %H:%M:%S", force=True
    )


def _load(cfg_path: str | None) -> Config:
    try:
        return load_config(cfg_path)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        raise SystemExit(2)


def _groups() -> set[str]:
    try:
        return {grp.getgrgid(gid).gr_name for gid in os.getgroups()}
    except (KeyError, OSError):
        return set()


def _print_json(obj: object) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _parse_day(value: str | None, cfg: Config) -> str:
    now = datetime.now(cfg.tz)
    if value in (None, "yesterday"):
        return (now.date() - timedelta(days=1)).isoformat()
    if value == "today":
        return now.date().isoformat()
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError as exc:
        raise SystemExit(f"--date 需要 yesterday/today/YYYY-MM-DD，收到 {value!r}") from exc


def cmd_check_config(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    now = datetime.now(cfg.tz).strftime("%Y-%m-%d %H:%M:%S")
    print(f"logwatch {__version__} 配置校验通过")
    print(f"配置文件：{cfg.path}")
    print(f"时区：{cfg.timezone}（当前 {now}）")
    print(f"轮询间隔：{cfg.poll_interval}s")
    print(f"数据库：{cfg.state_db}")
    print(f"数据保留：{cfg.retention_days} 天")
    print(
        f"日报：{cfg.report.daily_at.strftime('%H:%M')} 推送前一日，"
        f"Top {cfg.report.top_errors}，每类 {cfg.report.samples_per_error} 条样例，"
        f"空日报={'推送' if cfg.report.send_when_empty else '不推送'}"
    )
    print(
        f"实时告警：{'开启' if cfg.alert.enabled else '关闭'}，"
        f"{cfg.alert.window_seconds}s 内 ≥{cfg.alert.threshold} 次，"
        f"冷却 {cfg.alert.cooldown_seconds}s"
    )
    if cfg.env_file:
        print(f"飞书 .env：{cfg.env_file}（优先级：环境变量 > .env > config.toml）")
    if cfg.has_webhook:
        print("飞书 webhook：已配置（地址不在此处显示）")
        if not cfg.feishu.webhook.startswith("https://"):
            print("  ⚠ webhook 通常应以 https:// 开头，请确认")
        if cfg.feishu.secret:
            print("飞书签名校验：已启用")
        if cfg.feishu.keyword:
            print(f"飞书关键词：{cfg.feishu.keyword}")
    else:
        print(
            "飞书 webhook：未配置（推送会跳过）。"
            "可设置 LOGWATCH_FEISHU_WEBHOOK / FEISHU_WEBHOOK_URL，"
            "或写入 config.toml 同目录的 .env"
        )

    print("规则：")
    for rule in cfg.rules:
        state = "启用" if rule.enabled else "停用"
        print(
            f"  - {rule.name}（{rule.severity}，{state}）："
            f"{rule.pattern[:100]}{'…' if len(rule.pattern) > 100 else ''}"
        )
    print("来源：")
    unreadable: list[str] = []
    for source in cfg.sources:
        state = "启用" if source.enabled else "停用"
        if source.type == "file":
            files = sorted(
                {p for pattern in source.paths for p in glob.glob(pattern)}
            ) if source.enabled else []
            readable = [p for p in files if os.access(p, os.R_OK)]
            unreadable += [p for p in files if p not in readable]
            detail = (
                f"匹配 {len(files)} 个文件（可读 {len(readable)}），"
                f"start={source.start_position}，paths={source.paths}"
            )
        elif source.type == "journal":
            detail = f"units={source.units or '全部'}"
        else:
            detail = f"containers={source.containers}"
        print(f"  - {source.type}/{source.name}（{state}）：{detail}")

    groups = _groups()
    if unreadable:
        print(f"  ⚠ 当前用户不可读：{', '.join(unreadable)}")
        print("    解决：sudo usermod -aG adm,systemd-journal admin 后重新登录")
    if (
        os.geteuid() != 0
        and any(s.type == "journal" and s.enabled for s in cfg.sources)
        and not ({"systemd-journal", "adm"} & groups)
    ):
        print("  ⚠ 当前用户不在 systemd-journal/adm 组，journal 只能看到自己的日志")
        print("    解决：sudo usermod -aG systemd-journal,adm admin 后重新登录")
    if (
        os.geteuid() != 0
        and any(s.type == "docker" and s.enabled for s in cfg.sources)
        and "docker" not in groups
    ):
        print("  ⚠ 当前用户不在 docker 组，Docker 来源会采集失败")
        print("    解决：sudo usermod -aG docker admin 后重新登录")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    runner = Runner(cfg)
    try:
        runner.run_forever()
    finally:
        runner.close()
    return 0


def cmd_poll(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    runner = Runner(cfg)
    try:
        stats = runner.poll_once()
        today = datetime.now(cfg.tz).date().isoformat()
        today_count = runner.store.count_day(today)
    finally:
        runner.close()
    for item in stats:
        warn = f"  警告：{'; '.join(item.warnings)}" if item.warnings else ""
        print(
            f"[{item.source}] 扫描对象={item.files_or_entries} "
            f"读取行={item.lines_read} 新增告警={item.matched}{warn}"
        )
    print(f"今日（{today}）累计告警：{today_count} 次")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    day = _parse_day(args.date, cfg)
    if not args.dry_run and not cfg.has_webhook:
        print(
            "未配置飞书 webhook，无法推送。可先加 --dry-run 预览卡片内容。",
            file=sys.stderr,
        )
        return 2
    runner = Runner(cfg)
    try:
        result = runner.send_daily_report(day, dry_run=args.dry_run, allow_empty=True)
    except FeishuError as exc:
        print(f"推送失败：{exc}", file=sys.stderr)
        return 1
    finally:
        runner.close()
    if result is None:
        print("未生成日报（请检查数据库或配置）", file=sys.stderr)
        return 1
    if args.dry_run:
        _print_json(result["card"])
    else:
        print(f"已推送 {day} 日报，共 {result['total']} 次告警")
    return 0


def cmd_alert_check(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    if not cfg.alert.enabled:
        print("实时告警已在配置中关闭（[alert].enabled = false）")
        return 0
    runner = Runner(cfg)
    try:
        card = runner.check_alert(dry_run=args.dry_run, force=args.force)
    except FeishuError as exc:
        print(f"推送失败：{exc}", file=sys.stderr)
        return 1
    finally:
        runner.close()
    if card is None:
        print(
            f"当前 {cfg.alert.window_seconds}s 窗口内未达到阈值 "
            f"{cfg.alert.threshold} 次，或仍在冷却期（可加 --force 忽略冷却）"
        )
        return 0
    if args.dry_run:
        _print_json(card)
    else:
        print("已推送实时告警卡片")
    return 0


def cmd_send_test(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    card = build_test_card(cfg)
    try:
        result = send_card(
            cfg.feishu.webhook,
            cfg.feishu.secret,
            card,
            keyword=cfg.feishu.keyword,
            dry_run=args.dry_run,
        )
    except FeishuError as exc:
        print(f"推送失败：{exc}", file=sys.stderr)
        return 1
    if args.dry_run:
        _print_json(result)
    else:
        print("测试消息已推送，请到飞书群查看")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    store = Store(cfg.state_db)
    try:
        now = datetime.now(cfg.tz)
        today = now.date()
        print(f"配置文件：{cfg.path}")
        print(f"数据库：{cfg.state_db}")
        print(f"时区：{cfg.timezone}（当前 {now.strftime('%Y-%m-%d %H:%M:%S')}）")
        print(f"今日（{today.isoformat()}）累计告警：{store.count_day(today.isoformat())} 次")
        print("最近 7 天：")
        for offset in range(6, -1, -1):
            day = (today - timedelta(days=offset)).isoformat()
            mark = "  ← 今天" if offset == 0 else ""
            print(f"  {day}  {store.count_day(day):>6} 次{mark}")
        total = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        print(f"数据库总记录：{total} 条 · 偏移记录：{store.offset_count()} 条")
    finally:
        store.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logwatch",
        description="轮询采集日志错误、统计每日告警次数并推送到飞书",
        epilog="示例：logwatch -c config.toml poll",
    )
    parser.add_argument("-c", "--config", help="配置文件路径（默认 ./config.toml）")
    parser.add_argument(
        "--log-level",
        default=os.environ.get("LOGWATCH_LOG_LEVEL", "INFO"),
        type=str.upper,
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="日志级别（默认 INFO）",
    )
    parser.add_argument("--version", action="version", version=f"logwatch {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("run", help="常驻运行：轮询 + 实时告警 + 每日汇总").set_defaults(
        func=cmd_run
    )
    sub.add_parser("poll", help="只执行一轮采集，打印本次统计").set_defaults(
        func=cmd_poll
    )

    report = sub.add_parser("report", help="生成/推送某天的汇总日报")
    report.add_argument(
        "--date", default="yesterday", help="yesterday、today 或 YYYY-MM-DD（默认 yesterday）"
    )
    report.add_argument("--dry-run", action="store_true", help="只打印卡片 JSON，不推送")
    report.set_defaults(func=cmd_report)

    alert = sub.add_parser("alert-check", help="立即检查实时告警阈值")
    alert.add_argument("--dry-run", action="store_true", help="只打印卡片 JSON，不推送")
    alert.add_argument("--force", action="store_true", help="忽略冷却时间")
    alert.set_defaults(func=cmd_alert_check)

    test = sub.add_parser("send-test", help="推送一条测试卡片")
    test.add_argument("--dry-run", action="store_true", help="只打印请求 JSON，不推送")
    test.set_defaults(func=cmd_send_test)

    sub.add_parser("status", help="查看最近 7 天告警次数与数据库状态").set_defaults(
        func=cmd_status
    )
    sub.add_parser("check-config", help="校验配置并打印生效配置").set_defaults(
        func=cmd_check_config
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _setup_logging(args.log_level)
    try:
        return int(args.func(args))
    except SystemExit:
        raise
    except KeyboardInterrupt:
        print("已中断", file=sys.stderr)
        return 130
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2
    except FeishuError as exc:
        print(f"飞书推送失败：{exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"运行失败：{exc}", file=sys.stderr)
        return 1
