# NetAudit — 网络设备合规性检查

SSH 连接 Cisco IOS / H3C Comware 设备，执行 25 项安全基线检查，生成合规性 Excel 报告。

## 功能

- **Web 管理界面** — 添加设备、批量检查、实时进度、结果展示
- **SSH 自动检测** — netmiko 连接设备，自动执行检查命令
- **25 项安全基线** — 覆盖 8 大安全域
- **双平台支持** — Cisco IOS 和 H3C Comware 命令自动适配
- **原始数据保存** — 所有命令输出存为 txt 文件（审计留档）
- **Excel 报告** — 三个 Sheet（概览/详情/不合规项），含条件格式

## 检查项

| 安全域 | 规则数 | 检查内容 |
|--------|--------|----------|
| AAA认证 | 5 | AAA启用、RADIUS/TACACS+、授权、计费、本地用户 |
| 密码安全 | 3 | 密码加密、Enable Secret、复杂度策略 |
| SSH安全 | 3 | SSH v2、超时、Telnet禁用 |
| SNMP安全 | 3 | 默认Community、v3、ACL限制 |
| 日志审计 | 3 | 日志启用、远程服务器、级别配置 |
| NTP时钟 | 2 | NTP同步、NTP认证 |
| VTY安全 | 3 | 登录认证、ACL限制、会话超时 |
| 接口/策略 | 3 | Console超时、登录Banner、未用端口 |

## 安装

```bash
cd ~/Projects/net-audit
pip install -r requirements.txt
```

## 启动

```bash
uvicorn app:app --host 0.0.0.0 --port 5201
```

浏览器访问 `http://localhost:5201`

## 使用

1. 填写设备 IP、端口、用户名、密码、设备类型
2. 点击「+ 添加设备」（支持批量添加多台）
3. 点击「开始检查」
4. 查看实时进度和检查结果
5. 下载原始数据（txt）和合规报告（Excel）

## 输出文件

```
output/
├── raw/       # 原始命令输出 {ip}_{timestamp}.txt
└── reports/   # Excel合规报告 合规报告_{ip}_{timestamp}.xlsx
```

### Excel 报告结构

- **Sheet 1 - 检查概览**: 设备信息、合规率、分类统计
- **Sheet 2 - 检查详情**: 25 项检查的完整结果、证据、修复建议
- **Sheet 3 - 不合规项**: 仅列出失败/警告项及对应修复命令

## 配置说明

| 参数 | 说明 |
|------|------|
| 设备IP | 网络设备管理 IP |
| SSH端口 | 默认 22 |
| 用户名/密码 | SSH 登录凭据 |
| 设备类型 | `Cisco IOS` 或 `H3C Comware` |
| Enable密码 | Cisco 特权模式密码（可选） |

## 依赖

- Python 3.10+
- fastapi, uvicorn — Web 服务
- netmiko — SSH 网络设备连接
- openpyxl — Excel 报告生成
- pydantic — 数据验证

## 注意

- 确保运行环境可 SSH 到目标设备
- 检查结果基于命令输出的文本分析，部分规则可能需根据实际设备版本微调
- 建议在安全网络环境下使用，避免凭据泄露
