# lanscan-web

[English](README.md)

一个编译成单个静态程序的局域网监控工具。它按计划扫描家里的网络，按 MAC 地址记录见过的每一台设备，网络有变化时告警：出现新设备、某个 IP 突然换成了另一个 MAC、网关 MAC 变化、必须在线的设备掉线、有设备用 ARP 请求扫描整个局域网等。所有信息在自带的网页上查看（中文或英文），告警可以推送到手机。

它原本是为改造后的创维 **E900V20D** Android 机顶盒写的（armv7、已 root、无界面运行），也可以在任何 Linux 机器上运行。Windows 可用于开发（模拟数据，不抓包）。

## 功能

- **扫描**：有 nmap 时用 `nmap -sn -PR`，否则用 TCP 扫描；在线判断综合扫描结果、被动监听和内核邻居表（通过 rtnetlink 读取，只认 `REACHABLE` 状态）。
- **被动监听**（Linux，需要 root 或 `CAP_NET_RAW`）：用 `AF_PACKET` + BPF 监听 ARP 和 DHCP 广播，不占用端口。新设备几秒内被发现；检测 IP 冲突、MAC 来回切换（疑似 ARP 欺骗）、以太网源 MAC 与 ARP 发送方不一致、内网 ARP 扫描；采集 DHCP 主机名和厂商类别。
- **基线**：已知设备清单。基线外设备上线时产生“新设备”告警；可在页面上加入、移出、合并。
- **设备档案**：名称、归属人、分组、位置；自动识别设备类型（内置规则 + 自定义规则），17 种图标；“重点设备”必须在线（超过宽限时间告警，恢复时通知）；归档、删除；每台设备的变更记录和在线时段。
- **告警**：去重窗口；按等级、状态、类型、关键词、时间段筛选；导出 CSV；批量标为已处理。
- **曲线**：每台设备一条泳道显示在线时间，带变更标记；本机 CPU / 内存 / 网络负载；鼠标悬停显示数值。
- **健康页**：关键服务（只监控）、进程 Top、磁盘、程序自身指标、重启记录、一行总结。
- **推送**：企业微信机器人、Server酱、PushPlus、WxPusher、飞书机器人、Bark 或自定义 Webhook；一次扫描的告警合并为一条；可对 MAC 和 IP 脱敏。通过 `curl` 发送。
- **语言**：简体中文（默认）和 English，任意页面右上角切换（配置项 `ui_lang`）。已保存的告警详情保持产生时的语言。
- **小巧**：静态程序约 1.5 MB（musl），不依赖系统库，数据都存为文件（不用数据库）。

## 安全设计

- 只有一个账号（`admin`）。首次登录必须先把默认密码 `admin` 改掉，否则其他功能都不能用。
- 密码以 PBKDF2-HMAC-SHA256 保存；会话为随机令牌，磁盘上只存它的 SHA-256；Cookie 为 `HttpOnly`、`SameSite=Lax`（经 HTTPS 反代时加 `Secure`）。
- 登录失败限流并锁定；大量失败时产生全局告警。
- 每个请求检查 `Host` 白名单（防 DNS 重绑定）；每个修改操作检查 `Origin` / `Referer` 和 CSRF 令牌。
- 严格的 Content-Security-Policy（不允许内联脚本和样式）、`X-Frame-Options: DENY`，任何操作都不放在 URL 里。
- HTTP 服务限制请求大小、每个请求的总时间（10 秒）和连接数（总共 64、单个 IP 48）。

安全问题请私下报告，见 [SECURITY.md](SECURITY.md)。

## 快速试用（开发模式）

开发模式不扫描真实网络，而是依次回放内置的 6 份 nmap 样本（新设备、MAC 变更、离线等）；推送只写入 `push_outbox.log`，不真正发送；每个页面顶部有开发模式标识。

```bash
cargo build --release
./target/release/lanscan-web --profile dev --data ./devdata --listen 127.0.0.1:8088
```

打开 <http://127.0.0.1:8088>，用 `admin` / `admin` 登录并修改密码，然后点“立即扫描”，再用顶部横幅里的“切换到下一份样本”依次查看各份样本。

## 编译

需要 Rust 1.89 或更新版本。依赖全部是纯 Rust（`sha2`、`hmac`、`pbkdf2`、`getrandom`、`libc`），不需要 C 编译器。

```bash
# 当前机器
cargo build --release

# 静态链接的 Linux 程序，用 Rust 自带的 rust-lld 链接
rustup target add x86_64-unknown-linux-musl armv7-unknown-linux-musleabi
export RUSTFLAGS='-C link-self-contained=yes -C linker-flavor=ld.lld'
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABI_LINKER=rust-lld
cargo build --release --target x86_64-unknown-linux-musl
cargo build --release --target armv7-unknown-linux-musleabi
```

Windows 上没有 C 编译器时，用 GNU 工具链：`cargo +stable-x86_64-pc-windows-gnu build --release`。

## 正式运行

```bash
lanscan-web [--data DIR] [--security-dir DIR] [--listen ADDR] [--first-scan-delay SECS]
```

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--data` | `/data/local/lanscan-web` | 设置、账号、设备档案、日志 |
| `--security-dir` | `/data/local/security` | 扫描结果、基线、告警、历史 |
| `--listen` | 取自 `config.conf`（`0.0.0.0:8088`） | 监听地址 |
| `--profile dev` | 关闭 | 开发模式（见上） |

说明：

- **接管前为只读**：本程序替代了早先的 shell 扫描脚本，所以正式模式下启动时是只读的（不扫描、不写数据），直到 `<security-dir>/LANSCAN_ACTIVE` 文件存在并且没有 `scan-daemon.sh` 在运行。创建这个标记即可让它接管：`touch /data/local/security/LANSCAN_ACTIVE`。
- 程序在前台运行，日志写在 `<data>/app.log`（512 KB 轮转），不会自己转入后台或自动重启：请用 init 系统、开机脚本或看门狗拉起，用 SIGTERM 停止（会先保存数据）。后台线程卡住时，心跳自检会让进程退出，由看门狗重新拉起。
- 系统需要：`nmap`（扫描效果最好，没有时用 TCP 扫描）、`curl`（推送）、root 或 `CAP_NET_RAW`（被动监听和内网扫描检测）。
- 网页没有 TLS。需要 HTTPS 时放在反向代理后面（并在设置页打开“经 HTTPS 反代”），或通过 VPN 访问；不要直接暴露到公网。
- 扫描的网段、网关等都在设置页（或 `config.conf`）中设置。默认网段 `192.168.1.0/24`，网关 `192.168.1.1`。

开发模式专用的环境变量（正式模式下忽略）：`LANSCAN_PBKDF2_ITER`、`LANSCAN_HEARTBEAT_SECS`、`LANSCAN_DEBUG_STALL=scheduler`、`LANSCAN_REAL_PUSH=1`、`LANSCAN_GRACE_SECS`、`LANSCAN_PRESENCE_TICK_SECS`、`LANSCAN_HEALTH_SECS`、`LANSCAN_TEST_LOCAL_IPS`、`LANSCAN_DEDUPE_SECS`、`LANSCAN_MACCHG_QUIET_SECS`、`LANSCAN_SCAN_WINDOW_SECS`（供集成测试缩短等待时间、模拟场景）。

## 测试

```bash
cargo test
# 集成测试：Python 3，只用标准库；每个测试以开发模式启动程序
python3 -I tests/it_web.py target/release/lanscan-web
python3 -I tests/it_phase2.py target/release/lanscan-web    # 被动监听部分需要 root
python3 -I tests/it_phase3.py target/release/lanscan-web
python3 -I tests/it_phase31.py target/release/lanscan-web
python3 -I tests/it_phase32.py target/release/lanscan-web
python3 -I tests/it_phase33.py target/release/lanscan-web   # 内网扫描检测需要 root
python3 -I tests/it_phase34.py target/release/lanscan-web
python3 -I tests/it_phase35.py target/release/lanscan-web
python3 -I tests/it_phase36.py target/release/lanscan-web
sudo sh tests/bug01_neigh.sh target/release/lanscan-web     # Linux root：模拟关机设备留下的 STALE 邻居条目
```

测试使用 127.0.0.1 的 18088–18091 端口。没有 root 时，被动监听相关的测试检查程序能正常降级。

## 目录结构

```
src/
  main.rs      启动、参数、能力探测、重启识别、退出
  app.rs       应用状态、扫描流程、后台线程（调度、采样、对时、在线复查、被动监听、健康、推送、心跳）
  web.rs       路由、安全中间件、JSON 接口
  http.rs      精简的 HTTP/1.1 服务（带各种限制）
  auth.rs      密码、会话、登录前令牌、登录限流
  config.rs    config.conf 解析与校验
  store.rs     原子写文件、设备注册表、告警、历史、曲线、负载、审计、保留策略
  scan.rs      nmap / TCP 扫描 / 模拟回放，nmap 输出解析
  neigh.rs     通过 rtnetlink 读取邻居状态
  rules.rs     告警规则与去重
  alertq.rs    告警筛选与 CSV 导出
  push.rs      推送通道、脱敏、合并、curl
  passive.rs   帧解析、ARP 分析、ARP 扫描统计、AF_PACKET 套接字
  presence.rs  在线时段、重点设备状态机
  profile.rs   设备档案与变更记录
  classify.rs  设备类型识别
  health.rs    进程、磁盘、服务、重启、自身指标
  clock.rs     时间可信度（chrony）、时间跳变
  runtime.rs   心跳、接管判断、单实例锁、信号、本机地址
  i18n.rs      多语言：语言文件、页面模板、延迟翻译的消息
assets/        页面、app.js、style.css、开发模式用的 nmap 样本
assets/i18n/   zh-CN.json、en.json
tests/         集成测试（Python 3 标准库）
```

## 许可证

[MIT](LICENSE)
