# cyber-lab-notes

个人网络安全实验工具集：把平时做实验写的小工具整理成可复现、可一键启动的工程。

> ⚠️ **免责声明**
> 本项目所有代码仅用于**自有环境**或**已获得书面授权的隔离实验网络**中的安全学习与研究。
> 禁止用于任何未授权的真实目标、生产网络或他人设备。使用者需自行承担全部法律责任。
> 部分工具具备流量劫持、凭据捕获能力，请务必在断网的纯实验网段中使用。

## 工具列表

| 工具 | 说明 | 状态 |
| --- | --- | --- |
| [mitm-lab](mitm-lab/) | 基于 dnsmasq 的 DHCP + DNS 中间人实验台，含钓鱼页、站点前端克隆、Web 图形控制台 | 可用 |
| [arp-spoof-web](arp-spoof-web/) | 基于 Flask 的 ARP 欺骗实验 Web 控制台，含主机发现、一键双向欺骗、实时检测与自动还原 | 可用 |

### mitm-lab

- 伪造 DHCP：只服务指定目标 MAC，网关/DNS 指向攻击机
- DNS 劫持：目标域名解析到攻击机，处理 AAAA 与 CNAME 链
- 钓鱼 Web：HTTP/HTTPS，表单字段写入本地 JSONL
- 站点前端克隆：输入域名抓取首页与静态资源，生成可切换克隆页
- Web 图形控制台：启停服务、改配置、看租约/凭据/日志、管理克隆
- 一键启动 + Web/DNS/DHCP 三部分自检

快速开始：

```bash
cd mitm-lab
./lab.sh init          # 生成 lab.conf
./lab.sh doctor        # 环境检查
./start.sh             # 一键启动
```

详细说明见 [mitm-lab/README.md](mitm-lab/README.md)。

### arp-spoof-web

- 环境识别：自动填充网卡、本机 IP/MAC、网关与网段
- 主机发现：ARP 扫描同网段在线主机，一键设为目标
- 一键双向欺骗：同时毒化受害机与网关的 ARP 缓存，自动开启 IP 转发
- 实时监控：伪造包统计、IP-MAC 冲突告警、被劫持流量（DNS/TCP/ICMP）
- 安全还原：停止/退出时发送真实 MAC 纠正报文并关闭 IP 转发，仅监听 127.0.0.1

快速开始（需要 root）：

```bash
cd arp-spoof-web
sudo bash start.sh        # 默认 8080
sudo bash selftest.sh     # 端到端自测
```

详细说明见 [arp-spoof-web/README.md](arp-spoof-web/README.md)。

## 目录约定

```
<tool-name>/     # 每个实验一个目录，自带 README 与自检脚本
```

实验报告、抓包、截图原始素材等含环境信息的文件不纳入仓库。

## 许可

[MIT](LICENSE)
