# logwatch

轮询采集日志里的错误，统计每天的错误告警次数，并把「每日汇总 + 实时阈值告警」推送到飞书群。日报卡片里直接包含告警次数、来源分布、Top 错误和日志样例，不需要再点链接。

零第三方依赖：配置用标准库 `tomllib`，HTTP 用 `urllib`，数据落在本地 SQLite，`uv` 直接运行。

## 工作方式

```
日志文件 / /var/log / journalctl / docker logs
              │  每 poll_interval 秒增量轮询
              ▼
      规则匹配（正则）+ 错误指纹归一
              │
              ├─ 写入 SQLite（按天计数 + 原始日志明细）
              ├─ 最近 N 分钟错误数 ≥ 阈值 → 立即推送实时告警卡片
              └─ 每天 daily_at → 推送前一日汇总卡片
```

- **增量读取**：文件来源记录 inode + offset，文件轮转/截断会自动从头读；journal 用 `--after-cursor`，Docker 用最后一条日志时间戳，避免重复计数。
- **错误指纹**：去掉时间戳、数字、IP、UUID、十六进制后归并，例如 `db:5432`、`db:3306` 会归为同一类，日报按类展示次数。
- **两种推送**：
  - 日报：每天 09:00（可配）统计前一天，卡片内含次数、级别、来源、Top N 错误及样例日志；
  - 实时告警：最近 5 分钟（可配）超过阈值立刻推送，并有冷却时间防刷屏。
- **无 webhook 也能用**：采集、计数、`report --dry-run` 都正常，只是跳过推送。

## 目录

```
logwatch/
├── config.toml              # 生效配置（需按你的日志路径/飞书机器人修改）
├── logwatch-cli             # 便捷入口：./logwatch-cli ...
├── logwatch/                # 源码
│   ├── cli.py               # 命令行
│   ├── config.py            # TOML 配置加载与校验
│   ├── collectors.py        # file / journal / docker 采集器
│   ├── rules.py             # 错误规则、指纹归一
│   ├── store.py             # SQLite 存储
│   ├── report.py            # 飞书卡片生成
│   ├── feishu.py            # webhook 推送与签名
│   ├── runner.py            # 轮询循环、阈值告警、每日汇总
│   └── timeutil.py          # 时间解析
├── tests/test_logwatch.py   # 29 个单元测试
└── deploy/                  # systemd unit 与 env 示例
```

## 快速开始

```bash
cd /home/admin/logwatch
uv sync                                  # 创建 .venv（没有第三方依赖）
./logwatch-cli check-config              # 校验配置并查看生效项
./logwatch-cli poll                      # 手动跑一轮采集
./logwatch-cli status                    # 查看最近 7 天次数
./logwatch-cli report --date yesterday --dry-run   # 预览日报卡片 JSON
```

编辑 `config.toml`：

1. 把 `[[sources]] type="file" name="app"` 的 `enabled` 改为 `true`，`paths` 改成你的应用日志路径，例如 `["/data/app/logs/*.log"]`；
2. 按需调整 `[general].timezone`（默认 `Asia/Shanghai`）和 `[report].daily_at`；
3. 填飞书 webhook（见下一节）。

### 配置飞书机器人

1. 打开飞书群 → 右上角设置 → **群机器人** → **添加机器人** → **自定义机器人**；
2. 复制 Webhook 地址；
3. 安全设置二选一或都配：
   - **签名校验**：复制密钥，填到 `[feishu].secret` 或环境变量 `LOGWATCH_FEISHU_SECRET`；
   - **自定义关键词**：例如填 `告警`，同时把关键词填到 `[feishu].keyword`（卡片末尾会附加该关键词）；
4. 注入地址（推荐环境变量，避免密钥落盘）：

```bash
export LOGWATCH_FEISHU_WEBHOOK='https://open.feishu.cn/open-apis/bot/v2/hook/xxxxxxxx'
export LOGWATCH_FEISHU_SECRET='xxxxxxxx'      # 没开签名校验可不设
./logwatch-cli send-test                      # 群里应收到一条测试卡片
```

也可以直接写在 `config.toml` 的 `[feishu]` 段；环境变量优先级更高。

#### 从 .env 读取（兼容你现有的机器人项目）

logwatch 默认会自动读取 **`config.toml` 同目录的 `.env`**，也可以显式指定已有文件：

```toml
[feishu]
env_file = "/home/zhangxiaoyu/.local/python/bot/.env"
```

兼容这些变量名（与常见飞书机器人项目一致）：

```dotenv
FEISHU_WEBHOOK_URL=https://open.feishu.cn/open-apis/bot/v2/hook/xxxx
FEISHU_BOT_SECRET=xxxx
# 也支持：
# LOGWATCH_FEISHU_WEBHOOK / FEISHU_WEBHOOK
# LOGWATCH_FEISHU_SECRET / FEISHU_SECRET
# FEISHU_KEYWORD / LOGWATCH_FEISHU_KEYWORD
```

优先级从高到低：**进程环境变量 → .env → config.toml**。支持 `export KEY=value`、单双引号和行尾 `# 注释`。设置了 `LOGWATCH_ENV_FILE` 时优先使用该路径。

```bash
chmod 600 .env      # 建议仅本人可读
./logwatch-cli check-config   # 会显示实际读取的 .env 路径和 webhook 是否已配置
```

## 命令

| 命令 | 作用 |
| --- | --- |
| `./logwatch-cli run` | 常驻运行：轮询 + 实时告警 + 每日汇总 + 过期清理 |
| `./logwatch-cli poll` | 只采集一轮，打印每个来源读取行数/新增告警数 |
| `./logwatch-cli report --date yesterday` | 生成并推送某天日报；`--date today`、`--date 2026-11-26` 也可 |
| `./logwatch-cli report --date today --dry-run` | 只打印飞书卡片 JSON，不发送 |
| `./logwatch-cli alert-check` | 立即检查实时告警阈值；`--force` 忽略冷却，`--dry-run` 只看卡片 |
| `./logwatch-cli send-test` | 推送测试卡片，验证 webhook/签名/关键词 |
| `./logwatch-cli status` | 最近 7 天每日次数、数据库记录数、偏移记录数 |
| `./logwatch-cli check-config` | 校验配置，打印规则、来源、文件匹配数、飞书状态 |

全局参数需放在子命令前：`./logwatch-cli -c /path/config.toml poll`、`--log-level DEBUG run`。

## 配置说明

### `[general]`

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `poll_interval` | 60 | 轮询间隔秒数，最小 5 |
| `timezone` | `Asia/Shanghai` | 按此时区切分自然日；系统时区是 UTC 也建议保持业务时区 |
| `state_db` | `state/logwatch.db` | SQLite 路径，相对路径基于配置文件目录 |
| `retention_days` | 30 | 超过天数的明细每天自动清理 |

### `[report]`

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `daily_at` | `09:00` | 每天几点推送「前一天」汇总 |
| `top_errors` | 10 | 卡片展开前 N 类错误 |
| `samples_per_error` | 2 | 每类错误附几条日志样例 |
| `send_when_empty` | true | 0 错误是否也发日报（建议 true，可证明采集链路存活） |
| `max_card_chars` | 12000 | 卡片正文预算（UTF-8 字节），飞书单条消息上限约 30KB |

### `[alert]`

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `enabled` | true | 是否开启实时阈值告警 |
| `window_seconds` | 300 | 滚动窗口 |
| `threshold` | 20 | 窗口内达到该次数立即推送 |
| `cooldown_seconds` | 900 | 推送后冷却，避免刷屏 |

> 实时告警按**日志时间**统计；日志行解析不出时间时用采集时间。日报按同样规则归入自然日。

### `[feishu]`

- `env_file`：可选，显式指定 `.env` 路径；不填则自动读取配置文件同目录的 `.env`。
- `webhook`：自定义机器人地址；支持 `LOGWATCH_FEISHU_WEBHOOK` / `FEISHU_WEBHOOK_URL` / `FEISHU_WEBHOOK`。
- `secret`：签名校验密钥；支持 `LOGWATCH_FEISHU_SECRET` / `FEISHU_BOT_SECRET` / `FEISHU_SECRET`。
- `keyword`：机器人若要求自定义关键词，填这里，卡片末尾会附加「关键词：xxx」；也支持 `FEISHU_KEYWORD`。
- 优先级：进程环境变量 > `.env` > `config.toml`。

### `[[rules]]` 错误识别规则

按书写顺序匹配，**第一条命中生效**，因此 `critical` 要放在 `error` 前面。

```toml
[[rules]]
name = "critical"
pattern = '(?i)\b(fatal|panic|critical|emergency|segfault|out of memory|oom-kill)\b'
severity = "CRITICAL"
```

- `pattern`：Python 正则，建议用 TOML 单引号字面量 `'...'`，避免反斜杠转义；
- `severity`：`CRITICAL` / `ERROR` / `WARNING` / `INFO`，用于卡片分组；
- `enabled = false`：临时停用某条规则。

默认只统计错误，`warning` 规则是停用状态；需要一起统计时把 `enabled` 改为 `true`。

### `[[sources]]` 日志来源

#### 文件 / 目录

```toml
[[sources]]
type = "file"
name = "app"
enabled = true
paths = ["/data/app/logs/*.log", "/data/worker/logs/worker.log"]
include = '(?i)\b(error|exception|traceback|fatal|panic|critical)\b'  # 可选预过滤
start_position = "end"    # 或 "beginning"
max_bytes_per_poll = 4194304
max_line_bytes = 65536
```

- `paths` 支持 `*`、`?`、`[]` 通配符；相对路径基于配置文件目录。
- `include` 可选，先做一次关键字过滤，再套规则，能明显降低开销。
- 每轮最多读 `max_bytes_per_poll`，读不完下一轮继续；单行超过 `max_line_bytes` 会被丢弃。
- 文件轮转（inode 变化）或截断（size 变小）时自动从头读。
- `start_position`：首次见到该文件时从哪里开始。默认 `end` 只跟新写入内容，避免第一次把几 GB 历史日志全部回灌；设成 `beginning` 会从文件开头补读历史（受 `max_bytes_per_poll` 限制，分多轮读完）。
- 日志行有 ISO 时间戳时按真实时间归类，否则按采集时间归入当天。

#### journald

```toml
[[sources]]
type = "journal"
name = "journal"
enabled = true
units = []                 # 空 = 全部；或 ["nginx.service", "myapp.service"]
initial_lookback_seconds = 120
```

- 用 `journalctl -o json` + `--after-cursor` 增量读取，游标失效会自动重置；
- 普通用户默认只能看到自己的 journal，需要读全部时：

```bash
sudo usermod -aG systemd-journal,adm admin
# 重新登录（或重启服务）后生效
```

#### Docker

```toml
[[sources]]
type = "docker"
name = "docker"
enabled = true
containers = ["*"]         # 或 ["pg-demo", "nginx"]
initial_lookback_seconds = 120
```

- `*` 表示所有运行中的容器；每个容器单独记录最后时间戳；
- 需要当前用户在 `docker` 组（本机 `admin` 已可用 `docker ps`）；
- 卡片里来源名会显示为 `docker/<容器名>`。

> 同时启用 `syslog` 和 `journal` 时，同一条系统错误可能被两边各记一次（rsyslog 会把日志写入 journal）。介意重复计数的话，把其中一个来源 `enabled = false`。

## 常驻运行

### systemd（推荐）

```bash
cd /home/admin/logwatch
uv sync
sudo install -m 600 deploy/logwatch.env.example /etc/logwatch.env
sudo editor /etc/logwatch.env            # 填真实 webhook / secret
sudo cp deploy/logwatch.service /etc/systemd/system/logwatch.service
sudo systemctl daemon-reload
sudo systemctl enable --now logwatch
sudo systemctl status logwatch
sudo journalctl -u logwatch -f           # 查看运行日志
```

unit 里已设置 `User=admin`、`WorkingDirectory=/home/admin/logwatch`，并使用 `/home/admin/.local/bin/uv run --no-sync`。如果 uv 路径不同，改 `ExecStart`。

### 前台 / nohup

```bash
cd /home/admin/logwatch
./logwatch-cli run
# 或
nohup ./logwatch-cli run >> state/logwatch.out 2>&1 &
```

> 只运行一个实例。`systemd` 和 `nohup` 不要同时跑，否则同一份日志会被两个进程重复读取（SQLite 有并发写风险）。

## 飞书卡片内容

日报示例（文字版）：

```
日志告警日报 | 2026-11-26 · 12 次
──────────────────────────────
共 12 次告警（CRITICAL 2 · ERROR 10）
统计区间：2026-11-26 00:03:11 至 2026-11-26 23:58:02（Asia/Shanghai）

按来源
- app：8 次
- docker/pg-demo：4 次
规则：critical 2 · error 10

错误明细（共 5 类，按次数排序）
1. × 5 · ERROR
   ERROR Connection refused to db:{n} retry={n}
   - 11-26 10:00:01 · /data/app/logs/app.log · `...`
   ...
其余 2 类错误未在卡片内展开，完整明细保存在本地数据库。
```

- 卡片内容受 `max_card_chars`（UTF-8 字节预算）保护，超出时优先裁剪样例，并提示「其余 N 类…」；
- 0 错误时会发绿色「未发现错误告警」卡片（`send_when_empty = true` 时）；
- 完整原始日志始终在 SQLite 里，卡片只是摘要视图。

查询明细示例：

```bash
sqlite3 /home/admin/logwatch/state/logwatch.db \
  "SELECT ts, source, severity, message FROM events WHERE day='2026-11-26' ORDER BY ts;"
```

## 排查与调优

- **`poll` 显示新增 0**：确认文件在增长、`paths` 匹配到文件（`check-config` 会显示匹配数）；journal 权限不足会打印警告；Docker 需要 `docker` 组。
- **误报太多**：把 `error` 规则收窄，或在文件来源加 `include` 预过滤；也可先用 `enabled = false` 停用某来源观察。
- **收不到推送**：先 `send-test`；检查 webhook、签名密钥、关键词是否与机器人安全设置一致；`systemctl status logwatch` 看报错。
- **卡片太长**：调小 `report.top_errors` / `samples_per_error` / `max_card_chars`。
- **时区不对**：`[general].timezone` 决定日报切日，不是系统时区；改完重启。
- **重复次数**：`syslog` + `journal` 双采同一日志，或同一路径被多个 `[[sources]]` 包含；只保留一个。
- **日报没发**：进程需在 `daily_at` 之后运行；若启动时已过该时间，会立即补发前一天一次。发送失败会 10 分钟后重试。

## 测试

```bash
cd /home/admin/logwatch
uv run python -m unittest discover -s tests -v
```

## 安全提示

- webhook / secret 建议只放环境变量或 `/etc/logwatch.env`（`chmod 600`），不要把带密钥的 `config.toml` 提交或分享；
- 日志原文会被推送到飞书群，若日志含手机号、令牌等敏感信息，建议在应用侧脱敏或在规则 `include` 上收窄范围；
- 卡片文本已做基础转义（反引号、尖括号），避免日志内容破坏排版或触发 @。
