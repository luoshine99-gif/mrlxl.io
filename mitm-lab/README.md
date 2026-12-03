# DHCP + DNS MITM Lab（授权实验环境）

基于 dnsmasq 的伪造 DHCP、DNS 劫持、钓鱼页面、**目标站点前端克隆**和 **Web 图形控制台**。
仅用于自己的隔离实验环境，请勿在未授权网络中使用。

## 功能一览

- 伪造 DHCP：只服务指定目标 MAC，下发的网关/DNS 指向 Kali
- DNS 劫持：把目标域名解析到 Kali，过滤 AAAA 并处理 CNAME 链
- 钓鱼 Web：HTTP/HTTPS，内置仿百度页 + 捕获表单字段
- **域名前端克隆**：输入域名自动抓取首页和静态资源，生成可切换的克隆站点
- **Web 图形控制台**：启动/停止/重启、配置编辑、租约、凭据、日志、DHCP 池耗尽、克隆管理
- 一键启动：`./start.sh`
- 自带 Web/DNS/DHCP 三部分自检

## 环境要求

### 系统

- Kali Linux 或 Debian 系（本实验在 Kali Linux 6.3 上验证）
- 需要 root/sudo 启动 DHCP/DNS 和操作 iptables
- 攻击机与目标 Win10 处于同一二层网段

### 必需依赖

```bash
sudo apt update
sudo apt install -y \
  dnsmasq iptables openssl curl dnsutils \
  python3 python3-scapy python3-requests python3-bs4
```

说明：

| 依赖 | 用途 |
| --- | --- |
| `dnsmasq` | 伪造 DHCP + DNS 劫持 |
| `iptables` | NAT / FORWARD 转发规则 |
| `openssl` | 生成钓鱼站自签名证书 |
| `curl`, `dnsutils` | 启动检查、自检、DNS 验证 |
| `python3-scapy` | DHCP 池耗尽、隔离 DHCP 自检 |
| `python3-requests` | 站点克隆抓取 |
| `python3-bs4` | HTML 解析（BeautifulSoup） |

如果 `python3-bs4` 软件包不存在，可以用 pip：

```bash
pip install requests beautifulsoup4
```

### 可选依赖

- `gcc` + `util-linux`（`unshare`）：运行隔离 netns DHCP 自检
- `chromium`：文档截图，不影响运行
- `zip`：打包发布

### 启动前检查

```bash
cd /home/kali/mitm-lab
./lab.sh doctor
```

`doctor` 会检查工具、Python 模块、端口、网卡、目标 ARP 和当前配置。

## 一键启动（推荐）

```bash
cd /home/kali/mitm-lab
./start.sh
```

`start.sh` 会自动：

1. 请求 sudo 密码；
2. 启动 DHCP/DNS/钓鱼 Web（如已运行会重启一次）；
3. 启动 Web 控制台；
4. 在终端打印访问地址：

```text
Web 控制台（本机）: http://127.0.0.1:8080/?token=...
```

打开该地址即可。控制台包含：

- **概览**：服务状态、目标租约、网关模式
- **配置**：编辑 `lab.conf`，保存/保存并重启
- **克隆**：输入域名克隆前端、查看克隆列表与时间、预览/启用/删除
- **租约**：DHCP 租约与剩余时间
- **凭据**：捕获的字段，密码默认掩码
- **日志**：dnsmasq / HTTP / 钓鱼 Web / 控制台日志

![Web 控制台概览](docs/dashboard.png)

只启动控制台、不重启现有服务：

```bash
./start.sh --gui-only
```

停止控制台和所有实验服务：

```bash
./stop.sh
```

远程访问（推荐 SSH 隧道）：

```bash
ssh -L 8080:127.0.0.1:8080 kali@<Kali-IP>
# 本地浏览器打开 http://127.0.0.1:8080/?token=...
```

只有在可信实验网络中才使用 `WEB_BIND=0.0.0.0 ./start.sh` 直接暴露控制台。

## 域名前端克隆

### Web 界面

进入“克隆”页：

1. 输入目标域名或 URL，例如 `https://www.baidu.com`；
2. 可选勾选“保留原始 JS”（默认关闭，不推荐）；
3. 点击“开始克隆”；
4. 克隆完成后，列表显示域名、克隆时间、资源数量、大小和启用状态；
5. 点击“预览”查看克隆效果，点击“启用”替换钓鱼页，点击“删除”移除克隆；
6. 克隆页表单会统一回传到 Kali，字段写入 `logs/credentials.log`。

> 如果克隆页提示 `not found`，通常是升级后仍在用旧的控制台进程。重新执行
> `./start.sh` 即可；新版本会强制重启 Web 控制台并加载最新代码。

![克隆管理](docs/clones.png)

克隆后的百度首页示例（静态资源已本地化）：

![克隆示例](docs/clone-demo.png)

### 命令行

```bash
python3 cloner.py https://www.baidu.com
```

克隆完成后，可在 Web 控制台“克隆”页启用，或：

```bash
python3 -c 'import clone_store; clone_store.set_active_clone("www.baidu.com_XXXXXXXX-XXXXXX")'
```

### 克隆能力与限制

- 默认抓取首页、CSS、图片、字体等静态资源，跨域静态资源也会尝试下载
- 默认**移除原始 JavaScript**，注入表单捕获脚本；对完全依赖 JS 渲染的站点可能不完整
- 单次限制：最多 160 个资源、总计 60MB、单个资源 10MB
- 默认拒绝解析到内网/回环地址的域名；如需克隆内网站点：
  ```bash
  CLONE_ALLOW_PRIVATE=1 python3 cloner.py http://intranet.example
  # 通过 start.sh 启动 GUI 时同样可设置该环境变量
  ```
- 克隆只保存静态前端，不会处理登录态、API 鉴权或后端交互
- 仅用于授权的隔离实验环境

克隆数据保存在：

```text
clones/<domain>/<timestamp>/
  index.html
  assets/...
  meta.json
```

当前启用的克隆记录在 `run/active_clone.json`，钓鱼服务会实时读取，切换克隆不需要重启。

## 目标 Win10 操作

管理员 CMD：

```bat
ipconfig /release
ipconfig /renew
ipconfig /flushdns
ipconfig /all
```

确认：

- `DHCP 服务器` = `192.168.80.135`
- `默认网关` = `192.168.80.135`（完整 MITM）或 `192.168.80.2`（仅 DNS 劫持）
- `DNS 服务器` = `192.168.80.135`
- `IPv4 地址` = `192.168.80.60`

然后打开目标域名（例如 `http://www.baidu.com`），会进入内置钓鱼页或已启用的克隆页。

## VMware DHCP 抢答

VMware NAT 自带 DHCP（`192.168.80.2`）会和 Kali 抢答。二选一：

**方案 A（最稳）：宿主机停止 VMware DHCP**

- Windows 宿主机：`services.msc` → `VMware DHCP Service` → 停止
- Linux 宿主机：`sudo systemctl stop vmware-dhcpd`（服务名可能不同）

**方案 B：Kali 上耗尽地址池**

```bash
sudo ./lab.sh starve
```

然后立刻在 Win10 上 `ipconfig /release && ipconfig /renew`。

## 外网不通

完整网关 MITM 下，目标所有出网流量经 Kali 转发。如果“能解析、钓鱼页能开、外网打不开”，
通常是 FORWARD 回程规则缺失：

```bash
sudo iptables -I FORWARD 1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
sudo iptables -I FORWARD 1 -i eth0 -o eth0 -d 192.168.80.0/24 -j ACCEPT
sudo iptables -I FORWARD 1 -i eth0 -o eth0 -s 192.168.80.0/24 -j ACCEPT
```

或改用 **DNS-only 模式**：在 `lab.conf` 中设置：

```ini
DHCP_GATEWAY=192.168.80.2
```

然后 `sudo ./lab.sh setup`，Win10 上 `ipconfig /release && /renew`。
此时目标出网直接走 VMware NAT，DNS 劫持和钓鱼页仍然有效。

## 命令行快速开始

```bash
cd /home/kali/mitm-lab

./lab.sh init                 # 生成 lab.conf
./lab.sh doctor               # 环境检查
./lab.sh setup --dry-run      # 只生成配置并检查（不需要 root）
./lab.sh selftest             # Web + DNS + DHCP 自检
sudo ./lab.sh setup           # 启动服务（无 Web 控制台）
./lab.sh status               # 查看租约/日志/凭据
sudo ./lab.sh starve          # 耗尽 VMware DHCP 池
sudo ./lab.sh teardown        # 停止服务并恢复
./lab.sh report               # 显示实验报告路径
```

## 配置文件

`lab.conf`（从 `lab.conf.example` 复制/由 `lab.sh init` 生成）：

| 变量 | 说明 |
| --- | --- |
| `IFACE` | 攻击机网卡，留空自动取默认路由网卡 |
| `TARGET_MAC` | 目标 Win10 的 MAC，只有它会被 DHCP 服务 |
| `TARGET_IP` | 分配给目标的地址 |
| `DHCP_GATEWAY` | 下发网关；留空=Kali（完整 MITM），`192.168.80.2`=仅 DNS 劫持 |
| `POOL_START` / `POOL_END` | DHCP 地址池，建议与 VMware NAT 池错开 |
| `PHISH_DOMAIN` | 钓鱼域名，默认 `baidu.com` |
| `EXTRA_SPOOF_DOMAINS` | 额外劫持域，默认 `shifen.com`（百度 CNAME 目标） |
| `UPSTREAM_DNS_1/2` | 非钓鱼域名的上游 DNS |
| `KALI_USER` | dnsmasq 降权用户 |

> 仓库不包含 `lab.conf`（其中含具体实验环境的目标 MAC/IP）。首次使用请执行 `./lab.sh init`，或 `cp lab.conf.example lab.conf` 后按自己的环境修改。

## 文件说明

| 文件/目录 | 作用 |
| --- | --- |
| `start.sh` / `stop.sh` | 一键启动/停止服务 + Web 控制台 |
| `lab.sh` | 统一 CLI：`start/stop/init/doctor/setup/starve/status/selftest/teardown/report` |
| `webui.py` | Web 控制台后端（标准库 + token 认证） |
| `web/` | 控制台前端（HTML/CSS/JS） |
| `cloner.py` | 静态前端克隆器（requests + BeautifulSoup） |
| `clone_store.py` | 克隆元数据、启用状态、路径安全 |
| `clones/` | 克隆站点数据（运行时生成） |
| `phish_server.py` | 钓鱼 Web，支持内置页和激活的克隆 |
| `phishing/index.html` | 内置仿百度首页 |
| `dhcp_starve.py` / `starve.sh` | DHCP 池耗尽 |
| `setup.sh` / `teardown.sh` / `status.sh` | 底层启动/停止/状态 |
| `tests/` | Web/DNS/DHCP 自检 |
| `docs/` | 控制台和克隆截图 |
| `实验报告.md` | 完整实验报告 |

## 自检

```bash
./lab.sh selftest
```

不需要 root，不触碰真实网段：

| 自检 | 内容 |
| --- | --- |
| Web | 临时端口启动钓鱼服务，验证页面和凭据 JSONL |
| DNS | 验证 A 劫持、AAAA 无答案、CNAME 目标域也被劫持 |
| DHCP | `unshare -Urn` 隔离命名空间中验证 MAC 过滤与完整 DORA |

## 已知限制

- 站点克隆是**静态前端克隆**，默认移除原始 JS；JS 渲染型站点可能不完整
- 克隆不处理登录态、验证码、后端 API 或 WebSocket
- 完整网关 MITM 需要正确的 FORWARD 回程规则，否则外网打不开
- 浏览器启用 DoH 会绕过本地 DNS 劫持
- 浏览器自动升级 HTTPS 时会看到自签名证书警告，建议显式访问 `http://` 地址
- Web 控制台默认只监听 `127.0.0.1` 并以 root 运行；远程访问建议 SSH 隧道
- 仅限授权的隔离实验环境

## 清理

```bash
sudo ./stop.sh
```

然后在 Win10 上执行 `ipconfig /release && ipconfig /renew` 恢复网络。
