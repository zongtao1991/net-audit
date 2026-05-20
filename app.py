"""网络设备合规性检查 — FastAPI Web Application.

改进：
- logging 全链路记录
- try-except 覆盖所有关键路径
- ThreadPoolExecutor 并行 SSH 连接
- 直接构建 dict 结果，无中间 DataFrame
"""

import logging
import os
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel

from ssh_client import SSHClient
from checker import ComplianceChecker, get_commands
from reporter import generate_report
from mailer import Mailer, SmtpConfig, build_report_email

# ── logging config ───────────────────────────────────────────

LOG_DIR = Path(__file__).parent / "output" / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(LOG_DIR / "netaudit.log", encoding="utf-8"),
    ],
)
log = logging.getLogger("netaudit")

# ── app setup ────────────────────────────────────────────────

app = FastAPI(title="NetAudit — 网络设备合规性检查")

BASE_DIR = Path(__file__).parent
RAW_DIR = BASE_DIR / "output" / "raw"
REPORT_DIR = BASE_DIR / "output" / "reports"
RAW_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

# 并行检查线程池（max_workers 控制同时 SSH 连接数）
MAX_WORKERS = int(os.environ.get("NETAUDIT_MAX_WORKERS", "5"))
executor = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="ssh")

tasks: dict[str, dict] = {}

# 邮件配置（内存存储，运行期间有效）
email_config: dict = {
    "enabled": False,
    "smtp_host": "",
    "smtp_port": 465,
    "username": "",
    "password": "",
    "sender": "",
    "recipients": [],   # 收件人列表
    "cc": [],            # 抄送列表
    "auto_send": True,   # 检查完成后自动发送
}


class DeviceInput(BaseModel):
    host: str
    port: int = 22
    username: str
    password: str
    device_type: str = "cisco_ios"
    enable_password: str = ""


class BatchInput(BaseModel):
    devices: list[DeviceInput]
    send_email: bool = True  # 本次检查是否发送邮件


class EmailConfigInput(BaseModel):
    enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 465
    username: str = ""
    password: str = ""
    sender: str = ""
    recipients: list[str] = []
    cc: list[str] = []
    auto_send: bool = True


# ── API ──────────────────────────────────────────────────────

@app.post("/api/check")
async def start_check(batch: BatchInput):
    if not batch.devices:
        raise HTTPException(400, "至少需要一台设备")

    task_id = str(uuid.uuid4())[:8]
    log.info("新建任务 %s: %d 台设备, 并行度=%d",
             task_id, len(batch.devices), MAX_WORKERS)

    tasks[task_id] = {
        "id": task_id,
        "status": "running",
        "total": len(batch.devices),
        "completed": 0,
        "current_device": "",
        "results": [],
        "started_at": datetime.now().isoformat(),
        "send_email": batch.send_email,
    }

    import asyncio
    loop = asyncio.get_event_loop()
    loop.run_in_executor(
        None, _run_parallel_checks, task_id,
        [d.model_dump() for d in batch.devices],
    )
    return {"task_id": task_id}


@app.get("/api/status/{task_id}")
async def get_status(task_id: str):
    if task_id not in tasks:
        raise HTTPException(404, "任务不存在")
    return tasks[task_id]


@app.get("/api/download/{subdir}/{filename}")
async def download_file(subdir: str, filename: str):
    if subdir not in ("raw", "reports"):
        raise HTTPException(400, "无效路径")
    base = RAW_DIR if subdir == "raw" else REPORT_DIR
    fp = base / filename
    # 安全检查：防止路径穿越
    try:
        fp.resolve().relative_to(base.resolve())
    except ValueError:
        raise HTTPException(403, "禁止访问")
    if not fp.exists():
        raise HTTPException(404, "文件不存在")
    return FileResponse(str(fp), filename=filename)


@app.get("/api/history")
async def get_history():
    try:
        reports = []
        for f in sorted(REPORT_DIR.glob("*.xlsx"), reverse=True):
            reports.append({
                "filename": f.name,
                "size": f.stat().st_size,
                "created": datetime.fromtimestamp(f.stat().st_mtime).isoformat(),
            })
        return reports
    except Exception as e:
        log.error("获取历史报告失败: %s", e)
        return []


# ── email API ─────────────────────────────────────────

@app.get("/api/email/config")
async def get_email_config():
    """获取邮件配置（密码脱敏）。"""
    safe = {**email_config}
    if safe.get("password"):
        safe["password"] = "*" * 6
    return safe


@app.post("/api/email/config")
async def set_email_config(cfg: EmailConfigInput):
    """保存邮件配置。"""
    global email_config
    new_cfg = cfg.model_dump()
    # 如果密码是掩码，保留原密码
    if new_cfg["password"] == "*" * 6:
        new_cfg["password"] = email_config.get("password", "")
    email_config.update(new_cfg)
    log.info("邮件配置已更新: host=%s, enabled=%s, recipients=%s",
             email_config["smtp_host"], email_config["enabled"],
             email_config["recipients"])
    return {"status": "ok"}


@app.post("/api/email/test")
async def test_email():
    """测试 SMTP 连接。"""
    if not email_config.get("smtp_host"):
        raise HTTPException(400, "SMTP服务器未配置")
    cfg = SmtpConfig(
        host=email_config["smtp_host"],
        port=email_config.get("smtp_port", 465),
        username=email_config.get("username", ""),
        password=email_config.get("password", ""),
        sender=email_config.get("sender", ""),
    )
    mailer = Mailer(cfg)
    ok, msg = mailer.test_connection()
    return {"success": ok, "message": msg}


@app.post("/api/email/send/{task_id}")
async def manual_send_email(task_id: str):
    """手动发送某次检查的报告邮件。"""
    if task_id not in tasks:
        raise HTTPException(404, "任务不存在")
    task = tasks[task_id]
    if task["status"] != "done":
        raise HTTPException(400, "任务未完成")
    ok, msg = _send_report_email(task)
    if not ok:
        raise HTTPException(500, msg)
    return {"success": True, "message": msg}


def _send_report_email(task: dict) -> tuple[bool, str]:
    """发送报告邮件（内部）。"""
    if not email_config.get("enabled"):
        return False, "邮件功能未启用"
    if not email_config.get("recipients"):
        return False, "收件人为空"

    cfg = SmtpConfig(
        host=email_config["smtp_host"],
        port=email_config.get("smtp_port", 465),
        username=email_config.get("username", ""),
        password=email_config.get("password", ""),
        sender=email_config.get("sender", ""),
    )
    mailer = Mailer(cfg)

    # 收集报告文件路径
    report_files = []
    for r in task.get("results", []):
        fname = r.get("report_file", "")
        if fname:
            fpath = REPORT_DIR / fname
            if fpath.exists():
                report_files.append(str(fpath))

    email_msg = build_report_email(
        device_results=task.get("results", []),
        report_files=report_files,
        recipients=email_config["recipients"],
        cc=email_config.get("cc"),
    )

    return mailer.send(email_msg)


# ── parallel check runner ────────────────────────────────────

def _run_parallel_checks(task_id: str, devices: list[dict]):
    """并行检查多台设备（ThreadPoolExecutor）。"""
    task = tasks[task_id]
    t0 = time.monotonic()

    # 提交所有设备到线程池
    future_map = {}
    for dev in devices:
        future = executor.submit(_check_single_device, dev)
        future_map[future] = dev["host"]
        log.info("[任务 %s] 提交设备 %s 到线程池", task_id, dev["host"])

    # 收集结果（先完成先处理）
    for future in as_completed(future_map):
        host = future_map[future]
        try:
            result = future.result(timeout=300)  # 单设备最长5分钟
        except TimeoutError:
            log.error("[任务 %s] 设备 %s 超时(300s)", task_id, host)
            result = _error_result(host, "cisco_ios", "检查超时(300秒)")
        except Exception as e:
            log.error("[任务 %s] 设备 %s 异常: %s", task_id, host, e)
            result = _error_result(host, "cisco_ios", f"未知错误: {e}")

        task["results"].append(result)
        task["completed"] += 1
        task["current_device"] = host
        log.info("[任务 %s] 完成 %d/%d: %s (%s)",
                 task_id, task["completed"], task["total"],
                 host, result.get("status", "?"))

    elapsed = time.monotonic() - t0
    task["status"] = "done"
    task["finished_at"] = datetime.now().isoformat()
    log.info("[任务 %s] 全部完成 (%.1fs), %d 台设备",
             task_id, elapsed, len(devices))

    # 自动发送邮件
    if task.get("send_email") and email_config.get("enabled") and email_config.get("auto_send"):
        try:
            ok, msg = _send_report_email(task)
            task["email_sent"] = ok
            task["email_message"] = msg
            log.info("[任务 %s] 邮件发送: %s — %s", task_id, ok, msg)
        except Exception as e:
            task["email_sent"] = False
            task["email_message"] = str(e)
            log.error("[任务 %s] 邮件发送异常: %s", task_id, e)


def _check_single_device(dev: dict) -> dict:
    """检查单台设备（在工作线程中运行）。"""
    host = dev["host"]
    t0 = time.monotonic()

    result = {
        "host": host,
        "device_type": dev["device_type"],
        "hostname": host,
        "status": "running",
        "checks": [],
        "raw_file": "",
        "report_file": "",
        "error": "",
        "summary": {},
    }

    client = SSHClient(
        host=host,
        username=dev["username"],
        password=dev["password"],
        device_type=dev["device_type"],
        port=dev["port"],
        enable_password=dev.get("enable_password", ""),
    )

    try:
        # 1. SSH 连接
        ok, msg = client.connect(retries=2)
        if not ok:
            log.warning("[%s] 连接失败: %s", host, msg)
            result["status"] = "error"
            result["error"] = msg
            return result

        result["hostname"] = client.hostname

        # 2. 执行命令
        commands = get_commands(dev["device_type"])
        outputs = client.execute_batch(commands)

        # 3. 保存原始数据
        try:
            raw_path = client.save_raw(str(RAW_DIR))
            result["raw_file"] = Path(raw_path).name
        except Exception as e:
            log.error("[%s] 保存原始数据失败: %s", host, e)

        # 4. 断开连接（尽早释放）
        client.disconnect()

        # 5. 合规检查（纯内存操作，无需连接）
        checker = ComplianceChecker(dev["device_type"])
        check_results = checker.run_all(outputs)

        # 6. 直接构建结果 dict（不经过 DataFrame）
        checks_data = [
            {
                "rule_id": cr.rule_id,
                "name": cr.name,
                "category": cr.category,
                "severity": cr.severity,
                "status": cr.status,
                "expected": cr.expected,
                "actual": cr.actual,
                "evidence": cr.evidence[:500],
                "fix_cisco": cr.fix_cisco,
                "fix_h3c": cr.fix_h3c,
            }
            for cr in check_results
        ]
        result["checks"] = checks_data

        # 7. 统计汇总
        total = len(checks_data)
        passed = sum(1 for c in checks_data if c["status"] == "pass")
        failed = sum(1 for c in checks_data if c["status"] == "fail")
        warned = sum(1 for c in checks_data if c["status"] == "warning")
        result["summary"] = {
            "total": total,
            "pass": passed,
            "fail": failed,
            "warning": warned,
            "rate": f"{passed / total * 100:.1f}%" if total else "N/A",
        }

        # 8. 生成 Excel 报告
        try:
            device_info = {
                "host": host,
                "hostname": client.hostname,
                "device_type": dev["device_type"],
                "port": dev["port"],
            }
            report_path = generate_report(
                device_info, check_results, result["raw_file"], str(REPORT_DIR)
            )
            result["report_file"] = Path(report_path).name
        except Exception as e:
            log.error("[%s] Excel报告生成失败: %s", host, e)
            result["error"] = f"报告生成失败: {e}"

        result["status"] = "done"
        elapsed = time.monotonic() - t0
        log.info("[%s] 单设备检查完成 (%.1fs): 合规率 %s",
                 host, elapsed, result["summary"].get("rate", "N/A"))

    except Exception as e:
        log.error("[%s] 检查过程未捕获异常: %s (%s)", host, e, type(e).__name__)
        result["status"] = "error"
        result["error"] = f"检查失败: {e}"
    finally:
        # 确保连接释放
        client.disconnect()

    return result


def _error_result(host: str, device_type: str, error: str) -> dict:
    return {
        "host": host,
        "device_type": device_type,
        "hostname": host,
        "status": "error",
        "checks": [],
        "raw_file": "",
        "report_file": "",
        "error": error,
        "summary": {},
    }


# ── HTML ─────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def index():
    return HTML_PAGE


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NetAudit — 网络设备合规性检查</title>
<style>
:root {
    --bg: #0f1117; --surface: #1a1d27; --surface2: #242836;
    --border: #2e3348; --text: #e4e6f0; --dim: #8b8fa8;
    --accent: #5b8af5; --green: #4caf50; --red: #ef5350;
    --orange: #ff9800; --yellow: #fdd835;
}
* { margin:0; padding:0; box-sizing:border-box; }
body { font-family:'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;
    background:var(--bg); color:var(--text); min-height:100vh; }
.container { max-width:1400px; margin:0 auto; padding:20px; }

.header { display:flex; align-items:center; gap:16px; margin-bottom:24px; padding-bottom:16px; border-bottom:1px solid var(--border); }
.header h1 { font-size:22px; color:var(--accent); }
.header .sub { color:var(--dim); font-size:13px; }

.layout { display:grid; grid-template-columns:380px 1fr; gap:20px; }
@media(max-width:900px){ .layout{grid-template-columns:1fr;} }

.panel { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:20px; }
.panel h2 { font-size:15px; color:var(--accent); margin-bottom:16px; }

.form-group { margin-bottom:12px; }
.form-group label { display:block; font-size:12px; color:var(--dim); margin-bottom:4px; }
.form-group input, .form-group select {
    width:100%; padding:8px 12px; background:var(--surface2); border:1px solid var(--border);
    border-radius:6px; color:var(--text); font-size:14px; outline:none; }
.form-group input:focus, .form-group select:focus { border-color:var(--accent); }
.form-row { display:grid; grid-template-columns:1fr 1fr; gap:10px; }

.btn { padding:8px 18px; border:none; border-radius:6px; cursor:pointer;
    font-size:13px; font-weight:600; transition:all .2s; }
.btn-primary { background:var(--accent); color:#fff; }
.btn-primary:hover { background:#4a7ae4; }
.btn-primary:disabled { background:#3a4a6a; cursor:not-allowed; }
.btn-add { background:var(--surface2); color:var(--text); border:1px solid var(--border); width:100%; margin-top:8px; }
.btn-add:hover { background:var(--border); }
.btn-sm { padding:4px 10px; font-size:11px; }
.btn-danger { background:var(--red); color:#fff; }
.btn-green { background:var(--green); color:#fff; }

.device-list { margin:16px 0; max-height:200px; overflow-y:auto; }
.device-item { display:flex; justify-content:space-between; align-items:center;
    padding:8px 12px; background:var(--surface2); border-radius:6px; margin-bottom:6px; font-size:13px; }
.device-item .info { color:var(--dim); font-size:11px; }
.device-item .type-badge { padding:2px 8px; border-radius:4px; font-size:11px; font-weight:600; }
.type-cisco { background:#1a3a5c; color:#5b8af5; }
.type-h3c { background:#3a1a3c; color:#c05bf5; }

.stats { display:grid; grid-template-columns:repeat(5,1fr); gap:8px; margin:16px 0; }
.stat-card { text-align:center; padding:12px 6px; background:var(--surface); border:1px solid var(--border); border-radius:8px; }
.stat-card .num { font-size:24px; font-weight:700; }
.stat-card .label { font-size:11px; color:var(--dim); margin-top:4px; }

.progress-bar { width:100%; height:6px; background:var(--surface2); border-radius:3px; overflow:hidden; margin:12px 0; }
.progress-bar .fill { height:100%; background:var(--accent); transition:width .3s; border-radius:3px; }

.result-device { background:var(--surface); border:1px solid var(--border); border-radius:10px; margin-bottom:16px; overflow:hidden; }
.result-header { display:flex; justify-content:space-between; align-items:center;
    padding:14px 18px; cursor:pointer; user-select:none; }
.result-header:hover { background:var(--surface2); }
.result-header .host { font-weight:600; font-size:15px; }
.result-header .badge { padding:3px 10px; border-radius:4px; font-size:12px; font-weight:600; }
.badge-pass { background:#1b3a25; color:var(--green); }
.badge-fail { background:#3a1b1b; color:var(--red); }
.badge-error { background:#3a2a1b; color:var(--orange); }

.result-body { display:none; padding:0 18px 18px; }
.result-body.open { display:block; }

.check-table { width:100%; border-collapse:collapse; font-size:13px; }
.check-table th { text-align:left; padding:8px 10px; background:var(--surface2); color:var(--dim);
    font-size:11px; text-transform:uppercase; letter-spacing:.5px; }
.check-table td { padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
.check-table tr:hover td { background:var(--surface2); }

.status-pass { color:var(--green); }
.status-fail { color:var(--red); font-weight:600; }
.status-warning { color:var(--orange); }
.severity-high { color:var(--red); }
.severity-medium { color:var(--orange); }
.severity-low { color:var(--yellow); }

.evidence-toggle { color:var(--accent); cursor:pointer; font-size:11px; }
.evidence-box { display:none; margin-top:6px; padding:8px; background:var(--bg);
    border-radius:4px; font-family:monospace; font-size:11px; white-space:pre-wrap;
    max-height:200px; overflow-y:auto; color:var(--dim); }

.downloads { display:flex; gap:8px; margin-top:12px; }

.history-list { max-height:300px; overflow-y:auto; }
.history-item { display:flex; justify-content:space-between; align-items:center;
    padding:8px 12px; border-bottom:1px solid var(--border); font-size:13px; }
.history-item a { color:var(--accent); text-decoration:none; }

.status-msg { text-align:center; padding:40px; color:var(--dim); font-size:14px; }

::-webkit-scrollbar { width:6px; }
::-webkit-scrollbar-track { background:var(--bg); }
::-webkit-scrollbar-thumb { background:var(--border); border-radius:3px; }
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>🔍 NetAudit</h1>
        <div>
            <div style="font-size:15px;font-weight:600;">网络设备合规性检查</div>
            <div class="sub">Cisco IOS / H3C Comware · 25项安全基线 · SSH并行检测</div>
        </div>
    </div>

    <div class="layout">
        <div>
            <div class="panel">
                <h2>📡 设备配置</h2>
                <div class="form-row">
                    <div class="form-group">
                        <label>设备IP</label>
                        <input id="inp-host" placeholder="192.168.1.1">
                    </div>
                    <div class="form-group">
                        <label>SSH端口</label>
                        <input id="inp-port" type="number" value="22">
                    </div>
                </div>
                <div class="form-row">
                    <div class="form-group">
                        <label>用户名</label>
                        <input id="inp-user" placeholder="admin">
                    </div>
                    <div class="form-group">
                        <label>密码</label>
                        <input id="inp-pass" type="password" placeholder="••••">
                    </div>
                </div>
                <div class="form-row">
                    <div class="form-group">
                        <label>设备类型</label>
                        <select id="inp-type">
                            <option value="cisco_ios">Cisco IOS</option>
                            <option value="h3c">H3C Comware</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label>Enable密码（可选）</label>
                        <input id="inp-enable" type="password" placeholder="可选">
                    </div>
                </div>
                <button class="btn btn-add" onclick="addDevice()">＋ 添加设备</button>
                <div class="device-list" id="device-list"></div>
                <div style="display:flex;gap:8px;margin-top:12px;">
                    <button class="btn btn-primary" id="btn-start" onclick="startCheck()" disabled>🚀 开始检查</button>
                    <button class="btn btn-add" onclick="clearDevices()">清空列表</button>
                </div>
            </div>
            <div class="panel" style="margin-top:16px;">
                <h2>📋 历史报告</h2>
                <div class="history-list" id="history-list"><div class="status-msg">加载中...</div></div>
            </div>

            <div class="panel" style="margin-top:16px;">
                <h2>✉️ 邮件配置</h2>
                <div class="form-row">
                    <div class="form-group">
                        <label>SMTP服务器</label>
                        <input id="mail-host" placeholder="smtp.qq.com">
                    </div>
                    <div class="form-group">
                        <label>端口 (SSL)</label>
                        <input id="mail-port" type="number" value="465">
                    </div>
                </div>
                <div class="form-row">
                    <div class="form-group">
                        <label>用户名</label>
                        <input id="mail-user" placeholder="user@example.com">
                    </div>
                    <div class="form-group">
                        <label>密码/授权码</label>
                        <input id="mail-pass" type="password" placeholder="授权码">
                    </div>
                </div>
                <div class="form-group">
                    <label>发件人（空则同用户名）</label>
                    <input id="mail-sender" placeholder="可选">
                </div>
                <div class="form-group">
                    <label>收件人（多个用逗号分隔）</label>
                    <input id="mail-to" placeholder="a@x.com, b@x.com">
                </div>
                <div class="form-group">
                    <label>抄送（可选）</label>
                    <input id="mail-cc" placeholder="cc@x.com">
                </div>
                <div style="display:flex;align-items:center;gap:12px;margin:12px 0;">
                    <label style="display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer;">
                        <input type="checkbox" id="mail-enabled"> 启用邮件
                    </label>
                    <label style="display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer;">
                        <input type="checkbox" id="mail-auto" checked> 检查完自动发送
                    </label>
                </div>
                <div style="display:flex;gap:8px;">
                    <button class="btn btn-add" onclick="saveMailConfig()">💾 保存配置</button>
                    <button class="btn btn-add" onclick="testMail()">🔌 测试连接</button>
                </div>
                <div id="mail-status" style="font-size:12px;margin-top:8px;color:var(--dim);"></div>
            </div>
        </div>

        <div>
            <div id="progress-area" style="display:none;">
                <div class="panel" style="margin-bottom:16px;">
                    <h2>⏳ 检查进度</h2>
                    <div style="display:flex;justify-content:space-between;font-size:13px;color:var(--dim);">
                        <span id="progress-text">准备中...</span>
                        <span id="progress-pct">0%</span>
                    </div>
                    <div class="progress-bar"><div class="fill" id="progress-fill" style="width:0%"></div></div>
                </div>
            </div>
            <div id="summary-area" style="display:none;"><div class="stats" id="stats-cards"></div></div>
            <div id="results-area"><div class="status-msg" id="empty-msg">添加设备并点击「开始检查」</div></div>
        </div>
    </div>
</div>

<script>
let devices = [];
let pollTimer = null;

function addDevice() {
    const host = document.getElementById('inp-host').value.trim();
    const port = parseInt(document.getElementById('inp-port').value) || 22;
    const username = document.getElementById('inp-user').value.trim();
    const password = document.getElementById('inp-pass').value;
    const device_type = document.getElementById('inp-type').value;
    const enable_password = document.getElementById('inp-enable').value;
    if (!host || !username || !password) { alert('请填写IP、用户名和密码'); return; }
    devices.push({ host, port, username, password, device_type, enable_password });
    renderDeviceList();
    document.getElementById('inp-host').value = '';
    document.getElementById('inp-host').focus();
}

function removeDevice(i) { devices.splice(i, 1); renderDeviceList(); }
function clearDevices() { devices = []; renderDeviceList(); }

function renderDeviceList() {
    const el = document.getElementById('device-list');
    document.getElementById('btn-start').disabled = devices.length === 0;
    if (devices.length === 0) { el.innerHTML = ''; return; }
    el.innerHTML = devices.map((d, i) => `
        <div class="device-item">
            <div>
                <span>${d.host}:${d.port}</span>
                <span class="type-badge ${d.device_type === 'cisco_ios' ? 'type-cisco' : 'type-h3c'}">
                    ${d.device_type === 'cisco_ios' ? 'Cisco' : 'H3C'}
                </span>
                <div class="info">${d.username}@${d.host}</div>
            </div>
            <button class="btn btn-sm btn-danger" onclick="removeDevice(${i})">✕</button>
        </div>
    `).join('');
}

async function startCheck() {
    if (devices.length === 0) return;
    document.getElementById('btn-start').disabled = true;
    document.getElementById('progress-area').style.display = 'block';
    document.getElementById('summary-area').style.display = 'none';
    document.getElementById('results-area').innerHTML = '';
    document.getElementById('empty-msg')?.remove();
    try {
        const res = await fetch('/api/check', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ devices, send_email: document.getElementById('mail-enabled')?.checked && document.getElementById('mail-auto')?.checked }),
        });
        if (!res.ok) { const e = await res.json(); alert(e.detail || '请求失败'); return; }
        const { task_id } = await res.json();
        pollStatus(task_id);
    } catch(e) {
        alert('网络错误: ' + e.message);
        document.getElementById('btn-start').disabled = false;
    }
}

function pollStatus(taskId) {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = setInterval(async () => {
        try {
            const res = await fetch(`/api/status/${taskId}`);
            const task = await res.json();
            updateProgress(task);
            if (task.status === 'done') {
                clearInterval(pollTimer);
                pollTimer = null;
                document.getElementById('btn-start').disabled = false;
                loadHistory();
            }
        } catch(e) { console.error('poll error', e); }
    }, 1000);
}

let lastTaskId = null;

function updateProgress(task) {
    lastTaskId = task.id;
    const pct = task.total > 0 ? Math.round(task.completed / task.total * 100) : 0;
    let statusText = task.status === 'done' ? `✅ 检查完成 (${task.completed}台)` : `正在检查... (${task.completed}/${task.total})`;
    // 邮件状态
    if (task.status === 'done' && task.email_sent === true) {
        statusText += ' ✉️ 报告已发送';
    } else if (task.status === 'done' && task.email_sent === false) {
        statusText += ` ✉️ 发送失败: ${task.email_message || ''}`;
    }
    document.getElementById('progress-text').textContent = statusText;
    document.getElementById('progress-pct').textContent = pct + '%';
    document.getElementById('progress-fill').style.width = pct + '%';
    if (task.results.length > 0) renderResults(task.results);
}

function renderResults(results) {
    let totalChecks=0, totalPass=0, totalFail=0, totalWarn=0;
    results.forEach(r => {
        if (r.summary) {
            totalChecks += r.summary.total||0; totalPass += r.summary.pass||0;
            totalFail += r.summary.fail||0; totalWarn += r.summary.warning||0;
        }
    });
    document.getElementById('summary-area').style.display = 'block';
    document.getElementById('stats-cards').innerHTML = `
        <div class="stat-card"><div class="num" style="color:var(--accent)">${results.length}</div><div class="label">设备数</div></div>
        <div class="stat-card"><div class="num" style="color:var(--text)">${totalChecks}</div><div class="label">检查项</div></div>
        <div class="stat-card"><div class="num" style="color:var(--green)">${totalPass}</div><div class="label">合规</div></div>
        <div class="stat-card"><div class="num" style="color:var(--red)">${totalFail}</div><div class="label">不合规</div></div>
        <div class="stat-card"><div class="num" style="color:var(--orange)">${totalWarn}</div><div class="label">警告</div></div>`;

    const area = document.getElementById('results-area');
    area.innerHTML = results.map((r, idx) => {
        if (r.status === 'error') {
            return `<div class="result-device"><div class="result-header">
                <div><span class="host">${r.host}</span> <span class="badge badge-error">连接失败</span></div>
                <span style="color:var(--dim);font-size:13px;">${esc(r.error)}</span></div></div>`;
        }
        const s = r.summary || {};
        const badgeCls = s.fail > 0 ? 'badge-fail' : 'badge-pass';
        const badgeText = s.fail > 0 ? `${s.fail}项不合规` : '全部合规';
        return `<div class="result-device">
            <div class="result-header" onclick="toggleResult(${idx})">
                <div>
                    <span class="host">${r.hostname || r.host}</span>
                    <span style="color:var(--dim);font-size:12px;margin-left:8px;">${r.host}</span>
                    <span class="type-badge ${r.device_type === 'cisco_ios' ? 'type-cisco' : 'type-h3c'}">
                        ${r.device_type === 'cisco_ios' ? 'Cisco' : 'H3C'}</span>
                    <span class="badge ${badgeCls}">${badgeText}</span>
                    <span style="color:var(--dim);font-size:12px;margin-left:8px;">合规率 ${s.rate || 'N/A'}</span>
                </div>
                <div class="downloads">
                    ${r.raw_file ? `<a class="btn btn-sm btn-add" href="/api/download/raw/${r.raw_file}" download>📄 原始数据</a>` : ''}
                    ${r.report_file ? `<a class="btn btn-sm btn-green" href="/api/download/reports/${r.report_file}" download>📊 Excel报告</a>` : ''}
                </div>
            </div>
            <div class="result-body" id="result-body-${idx}">${renderCheckTable(r.checks || [], r.device_type)}</div>
        </div>`;
    }).join('');
}

function renderCheckTable(checks, deviceType) {
    if (checks.length === 0) return '<div class="status-msg">无检查结果</div>';
    const si = { pass:'✅', fail:'❌', warning:'⚠️', error:'🔧', skip:'⏭️' };
    const sl = { high:'🔴高', medium:'🟠中', low:'🟡低' };
    return `<table class="check-table">
        <thead><tr><th>规则</th><th>检查项</th><th>安全域</th><th>等级</th><th>结果</th><th>期望</th><th>实际</th><th>操作</th></tr></thead>
        <tbody>${checks.map((c, i) => {
            const fix = deviceType === 'cisco_ios' ? c.fix_cisco : c.fix_h3c;
            return `<tr>
                <td>${c.rule_id}</td><td>${c.name}</td><td>${c.category}</td>
                <td class="severity-${c.severity}">${sl[c.severity]||c.severity}</td>
                <td class="status-${c.status}">${si[c.status]||''} ${c.status}</td>
                <td>${c.expected}</td><td>${c.actual}</td>
                <td><span class="evidence-toggle" onclick="toggleEvidence('ev-${i}')">📋 详情</span>
                    <div class="evidence-box" id="ev-${i}">证据:\n${esc(c.evidence)}\n\n修复建议:\n${esc(fix)}</div></td>
            </tr>`;
        }).join('')}</tbody></table>`;
}

function toggleResult(idx) { document.getElementById(`result-body-${idx}`).classList.toggle('open'); }
function toggleEvidence(id) { const el=document.getElementById(id); el.style.display=el.style.display==='block'?'none':'block'; }
function esc(s) { return s ? s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;') : ''; }

async function loadHistory() {
    const el = document.getElementById('history-list');
    try {
        const res = await fetch('/api/history');
        const files = await res.json();
        if (files.length === 0) { el.innerHTML = '<div class="status-msg">暂无历史报告</div>'; return; }
        el.innerHTML = files.map(f => `
            <div class="history-item">
                <div><div>${f.filename}</div><div style="font-size:11px;color:var(--dim)">${f.created?.replace('T',' ')}</div></div>
                <a href="/api/download/reports/${f.filename}" download class="btn btn-sm btn-green">下载</a>
            </div>`).join('');
    } catch { el.innerHTML = '<div class="status-msg">加载失败</div>'; }
}

document.getElementById('inp-host').addEventListener('keydown', e => { if (e.key === 'Enter') addDevice(); });

// ── email functions ──
async function loadMailConfig() {
    try {
        const res = await fetch('/api/email/config');
        const cfg = await res.json();
        document.getElementById('mail-host').value = cfg.smtp_host || '';
        document.getElementById('mail-port').value = cfg.smtp_port || 465;
        document.getElementById('mail-user').value = cfg.username || '';
        document.getElementById('mail-pass').value = cfg.password === '******' ? '******' : (cfg.password || '');
        document.getElementById('mail-sender').value = cfg.sender || '';
        document.getElementById('mail-to').value = (cfg.recipients || []).join(', ');
        document.getElementById('mail-cc').value = (cfg.cc || []).join(', ');
        document.getElementById('mail-enabled').checked = cfg.enabled || false;
        document.getElementById('mail-auto').checked = cfg.auto_send !== false;
    } catch(e) { console.error('load mail config', e); }
}

async function saveMailConfig() {
    const st = document.getElementById('mail-status');
    const cfg = {
        smtp_host: document.getElementById('mail-host').value.trim(),
        smtp_port: parseInt(document.getElementById('mail-port').value) || 465,
        username: document.getElementById('mail-user').value.trim(),
        password: document.getElementById('mail-pass').value,
        sender: document.getElementById('mail-sender').value.trim(),
        recipients: document.getElementById('mail-to').value.split(',').map(s=>s.trim()).filter(Boolean),
        cc: document.getElementById('mail-cc').value.split(',').map(s=>s.trim()).filter(Boolean),
        enabled: document.getElementById('mail-enabled').checked,
        auto_send: document.getElementById('mail-auto').checked,
    };
    try {
        const res = await fetch('/api/email/config', {
            method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(cfg)
        });
        if (res.ok) { st.textContent = '✅ 配置已保存'; st.style.color = 'var(--green)'; }
        else { const e = await res.json(); st.textContent = '❌ ' + (e.detail||'保存失败'); st.style.color = 'var(--red)'; }
    } catch(e) { st.textContent = '❌ 网络错误'; st.style.color = 'var(--red)'; }
}

async function testMail() {
    const st = document.getElementById('mail-status');
    st.textContent = '🔄 测试中...'; st.style.color = 'var(--dim)';
    await saveMailConfig();
    try {
        const res = await fetch('/api/email/test', { method: 'POST' });
        const data = await res.json();
        if (data.success) { st.textContent = '✅ SMTP连接成功'; st.style.color = 'var(--green)'; }
        else { st.textContent = '❌ ' + data.message; st.style.color = 'var(--red)'; }
    } catch(e) { st.textContent = '❌ 网络错误'; st.style.color = 'var(--red)'; }
}

loadHistory();
loadMailConfig();
</script>
</body>
</html>"""


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5201)
