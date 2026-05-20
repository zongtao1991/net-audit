"""SMTP_SSL 邮件发送模块 — 发送合规检查报告。

特性：
- SMTP_SSL 加密连接（端口465）
- 连接重试 + 超时控制
- HTML 邮件正文 + Excel 附件
- 多收件人支持
- 全链路 logging
"""

import logging
import mimetypes
import smtplib
import socket
import time
from dataclasses import dataclass, field
from email import encoders
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

log = logging.getLogger(__name__)


@dataclass
class SmtpConfig:
    host: str                       # SMTP 服务器
    port: int = 465                 # SMTP_SSL 默认端口
    username: str = ""              # 登录用户名
    password: str = ""              # 登录密码/授权码
    sender: str = ""                # 发件人地址（默认=username）
    timeout: int = 30               # 连接超时(秒)
    retries: int = 2                # 重试次数
    retry_delay: float = 3.0        # 重试间隔(秒)

    def __post_init__(self):
        if not self.sender:
            self.sender = self.username


@dataclass
class EmailMessage:
    to: list[str]                   # 收件人列表
    subject: str = ""
    body_html: str = ""
    body_text: str = ""             # 纯文本备选
    attachments: list[str] = field(default_factory=list)  # 文件路径列表
    cc: list[str] = field(default_factory=list)
    reply_to: str = ""


class Mailer:
    """SMTP_SSL 邮件发送器。"""

    def __init__(self, config: SmtpConfig):
        self.config = config

    def send(self, msg: EmailMessage) -> tuple[bool, str]:
        """发送邮件。返回 (success, message)。"""
        if not msg.to:
            return False, "收件人为空"
        if not self.config.host:
            return False, "SMTP服务器未配置"

        log.info("准备发送邮件: to=%s, subject=%s, 附件=%d",
                 msg.to, msg.subject, len(msg.attachments))

        # 构建 MIME 邮件
        try:
            mime = self._build_mime(msg)
        except Exception as e:
            log.error("构建邮件失败: %s", e)
            return False, f"构建邮件失败: {e}"

        # 发送（带重试）
        all_recipients = msg.to + msg.cc
        last_err = ""
        for attempt in range(1, self.config.retries + 1):
            try:
                log.info("SMTP_SSL 连接 %s:%d (attempt %d/%d)",
                         self.config.host, self.config.port,
                         attempt, self.config.retries)

                t0 = time.monotonic()
                with smtplib.SMTP_SSL(
                    self.config.host,
                    self.config.port,
                    timeout=self.config.timeout,
                ) as server:
                    # 登录
                    if self.config.username and self.config.password:
                        log.debug("SMTP 登录: %s", self.config.username)
                        server.login(self.config.username, self.config.password)

                    # 发送
                    server.sendmail(
                        self.config.sender,
                        all_recipients,
                        mime.as_string(),
                    )

                elapsed = time.monotonic() - t0
                log.info("邮件发送成功 (%.1fs): to=%s", elapsed, all_recipients)
                return True, "发送成功"

            except smtplib.SMTPAuthenticationError as e:
                log.error("SMTP 认证失败: %s", e)
                return False, f"SMTP认证失败: 用户名或密码/授权码错误 ({e.smtp_code})"

            except smtplib.SMTPRecipientsRefused as e:
                log.error("收件人被拒绝: %s", e)
                return False, f"收件人被拒绝: {e}"

            except smtplib.SMTPDataError as e:
                log.error("SMTP 数据错误: %s", e)
                return False, f"SMTP数据错误: {e.smtp_code} {e.smtp_error}"

            except smtplib.SMTPServerDisconnected as e:
                last_err = f"SMTP服务器断开连接: {e}"
                log.warning("attempt %d: %s", attempt, last_err)

            except socket.timeout:
                last_err = f"SMTP连接超时({self.config.timeout}s)"
                log.warning("attempt %d: %s", attempt, last_err)

            except ConnectionRefusedError:
                last_err = f"SMTP连接被拒绝 {self.config.host}:{self.config.port}"
                log.warning("attempt %d: %s", attempt, last_err)

            except OSError as e:
                last_err = f"网络错误: {e}"
                log.warning("attempt %d: %s", attempt, last_err)

            except Exception as e:
                last_err = f"未知错误: {type(e).__name__}: {e}"
                log.error("attempt %d: %s", attempt, last_err)

            # 重试前等待
            if attempt < self.config.retries:
                log.info("%.1fs 后重试...", self.config.retry_delay)
                time.sleep(self.config.retry_delay)

        log.error("邮件发送失败（已重试%d次）: %s", self.config.retries, last_err)
        return False, last_err

    def _build_mime(self, msg: EmailMessage) -> MIMEMultipart:
        """构建 MIME 邮件（HTML + 附件）。"""
        mime = MIMEMultipart("mixed")
        mime["From"] = self.config.sender
        mime["To"] = ", ".join(msg.to)
        if msg.cc:
            mime["Cc"] = ", ".join(msg.cc)
        mime["Subject"] = msg.subject
        if msg.reply_to:
            mime["Reply-To"] = msg.reply_to

        # 正文（HTML 优先，纯文本备选）
        if msg.body_html and msg.body_text:
            alt = MIMEMultipart("alternative")
            alt.attach(MIMEText(msg.body_text, "plain", "utf-8"))
            alt.attach(MIMEText(msg.body_html, "html", "utf-8"))
            mime.attach(alt)
        elif msg.body_html:
            mime.attach(MIMEText(msg.body_html, "html", "utf-8"))
        elif msg.body_text:
            mime.attach(MIMEText(msg.body_text, "plain", "utf-8"))

        # 附件
        for filepath in msg.attachments:
            fp = Path(filepath)
            if not fp.exists():
                log.warning("附件不存在，跳过: %s", filepath)
                continue
            try:
                ctype, _ = mimetypes.guess_type(str(fp))
                if ctype is None:
                    ctype = "application/octet-stream"
                maintype, subtype = ctype.split("/", 1)

                with open(fp, "rb") as f:
                    part = MIMEBase(maintype, subtype)
                    part.set_payload(f.read())
                encoders.encode_base64(part)
                part.add_header(
                    "Content-Disposition", "attachment",
                    filename=("utf-8", "", fp.name),
                )
                mime.attach(part)
                log.debug("附件已添加: %s (%d bytes)", fp.name, fp.stat().st_size)
            except Exception as e:
                log.error("添加附件失败 %s: %s", filepath, e)

        return mime

    def test_connection(self) -> tuple[bool, str]:
        """测试 SMTP 连接（不发送邮件）。"""
        try:
            log.info("测试 SMTP_SSL 连接 %s:%d", self.config.host, self.config.port)
            with smtplib.SMTP_SSL(
                self.config.host, self.config.port,
                timeout=self.config.timeout,
            ) as server:
                if self.config.username and self.config.password:
                    server.login(self.config.username, self.config.password)
                log.info("SMTP 连接测试成功")
                return True, "连接成功"
        except smtplib.SMTPAuthenticationError as e:
            return False, f"认证失败: {e.smtp_code}"
        except socket.timeout:
            return False, f"连接超时({self.config.timeout}s)"
        except Exception as e:
            return False, f"{type(e).__name__}: {e}"


# ── 报告邮件模板 ─────────────────────────────────────────────

def build_report_email(
    device_results: list[dict],
    report_files: list[str],
    recipients: list[str],
    cc: list[str] | None = None,
) -> EmailMessage:
    """根据检查结果构建报告邮件。"""
    now = time.strftime("%Y-%m-%d %H:%M")
    device_count = len(device_results)

    # 统计
    total_checks = sum(r.get("summary", {}).get("total", 0) for r in device_results)
    total_pass = sum(r.get("summary", {}).get("pass", 0) for r in device_results)
    total_fail = sum(r.get("summary", {}).get("fail", 0) for r in device_results)
    total_warn = sum(r.get("summary", {}).get("warning", 0) for r in device_results)
    errors = sum(1 for r in device_results if r.get("status") == "error")

    # 设备行
    device_rows = ""
    for r in device_results:
        host = r.get("host", "?")
        hostname = r.get("hostname", host)
        dtype = "Cisco" if r.get("device_type") == "cisco_ios" else "H3C"
        status = r.get("status", "?")
        summary = r.get("summary", {})

        if status == "error":
            status_html = f'<span style="color:#ef5350;">❌ {r.get("error", "连接失败")}</span>'
            rate = "-"
        else:
            fail_n = summary.get("fail", 0)
            rate = summary.get("rate", "N/A")
            if fail_n > 0:
                status_html = f'<span style="color:#ef5350;">{fail_n}项不合规</span>'
            else:
                status_html = '<span style="color:#4caf50;">✅ 全部合规</span>'

        device_rows += f"""<tr>
            <td style="padding:8px;border-bottom:1px solid #ddd;">{hostname}</td>
            <td style="padding:8px;border-bottom:1px solid #ddd;">{host}</td>
            <td style="padding:8px;border-bottom:1px solid #ddd;">{dtype}</td>
            <td style="padding:8px;border-bottom:1px solid #ddd;">{status_html}</td>
            <td style="padding:8px;border-bottom:1px solid #ddd;">{rate}</td>
        </tr>"""

    subject = f"[NetAudit] 合规检查报告 — {device_count}台设备 ({now})"

    body_html = f"""
    <div style="font-family:'Segoe UI','PingFang SC',sans-serif;max-width:700px;margin:0 auto;">
        <h2 style="color:#1F4E79;border-bottom:2px solid #1F4E79;padding-bottom:8px;">
            🔍 NetAudit 合规检查报告
        </h2>
        <p style="color:#666;font-size:14px;">检查时间: {now}</p>

        <table style="width:100%;border-collapse:collapse;margin:16px 0;">
            <tr>
                <td style="text-align:center;padding:16px;background:#E3F2FD;border-radius:8px 0 0 8px;">
                    <div style="font-size:28px;font-weight:bold;color:#1565C0;">{device_count}</div>
                    <div style="font-size:12px;color:#666;">设备数</div>
                </td>
                <td style="text-align:center;padding:16px;background:#E8F5E9;">
                    <div style="font-size:28px;font-weight:bold;color:#2E7D32;">{total_pass}</div>
                    <div style="font-size:12px;color:#666;">合规</div>
                </td>
                <td style="text-align:center;padding:16px;background:#FFEBEE;">
                    <div style="font-size:28px;font-weight:bold;color:#C62828;">{total_fail}</div>
                    <div style="font-size:12px;color:#666;">不合规</div>
                </td>
                <td style="text-align:center;padding:16px;background:#FFF3E0;">
                    <div style="font-size:28px;font-weight:bold;color:#E65100;">{total_warn}</div>
                    <div style="font-size:12px;color:#666;">警告</div>
                </td>
                <td style="text-align:center;padding:16px;background:#F5F5F5;border-radius:0 8px 8px 0;">
                    <div style="font-size:28px;font-weight:bold;color:#757575;">{errors}</div>
                    <div style="font-size:12px;color:#666;">连接失败</div>
                </td>
            </tr>
        </table>

        <h3 style="color:#1F4E79;">设备详情</h3>
        <table style="width:100%;border-collapse:collapse;font-size:14px;">
            <thead>
                <tr style="background:#1F4E79;color:#fff;">
                    <th style="padding:8px;text-align:left;">设备名</th>
                    <th style="padding:8px;text-align:left;">IP</th>
                    <th style="padding:8px;text-align:left;">类型</th>
                    <th style="padding:8px;text-align:left;">结果</th>
                    <th style="padding:8px;text-align:left;">合规率</th>
                </tr>
            </thead>
            <tbody>{device_rows}</tbody>
        </table>

        <p style="margin-top:20px;font-size:13px;color:#888;">
            📎 详细报告见附件 Excel（{len(report_files)}个文件）<br>
            此邮件由 NetAudit 自动发送
        </p>
    </div>
    """

    body_text = (
        f"NetAudit 合规检查报告 ({now})\n"
        f"设备: {device_count} | 合规: {total_pass} | 不合规: {total_fail} | "
        f"警告: {total_warn} | 失败: {errors}\n"
        f"详细报告见附件"
    )

    return EmailMessage(
        to=recipients,
        cc=cc or [],
        subject=subject,
        body_html=body_html,
        body_text=body_text,
        attachments=report_files,
    )
