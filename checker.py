"""Compliance check engine — 25 rules for Cisco IOS & H3C Comware."""

import logging
import re
import time
from dataclasses import dataclass

log = logging.getLogger(__name__)


@dataclass
class CheckResult:
    rule_id: str
    name: str
    category: str
    severity: str       # high / medium / low
    status: str         # pass / fail / warning / error / skip
    expected: str
    actual: str
    evidence: str       # truncated raw output
    fix_cisco: str
    fix_h3c: str
    description: str = ""


# ── helpers ──────────────────────────────────────────────────

def _has(text: str, *keywords) -> bool:
    t = text.lower()
    return all(k.lower() in t for k in keywords)


def _has_any(text: str, *keywords) -> bool:
    t = text.lower()
    return any(k.lower() in t for k in keywords)


def _rx(text: str, pattern: str, flags: int = 0) -> bool:
    return bool(re.search(pattern, text, re.I | re.M | flags))


def _lines(text: str, keyword: str, n: int = 5) -> str:
    hits = [l for l in text.splitlines() if keyword.lower() in l.lower()]
    return "\n".join(hits[:n]) if hits else "(未找到相关配置)"


def _trunc(text: str, maxlen: int = 500) -> str:
    return text[:maxlen] + "..." if len(text) > maxlen else text


# ── command sets ─────────────────────────────────────────────

CISCO_COMMANDS = [
    "show running-config",
    "show version",
    "show ip ssh",
    "show snmp community",
    "show snmp",
    "show logging",
    "show ntp status",
    "show ntp associations",
    "show ip interface brief",
    "show access-lists",
    "show privilege",
]

H3C_COMMANDS = [
    "display current-configuration",
    "display version",
    "display ssh server status",
    "display snmp-agent community",
    "display snmp-agent sys-info version",
    "display info-center",
    "display ntp-service status",
    "display interface brief",
    "display acl all",
    "display local-user",
    "display domain",
    "display password-control",
    "display user-interface",
]


def get_commands(device_type: str) -> list[str]:
    return CISCO_COMMANDS if device_type == "cisco_ios" else H3C_COMMANDS


# ── check engine ─────────────────────────────────────────────

class ComplianceChecker:
    def __init__(self, device_type: str):
        self.dt = device_type
        self.cisco = device_type == "cisco_ios"

    def cfg(self, o: dict) -> str:
        return o.get("show running-config", "") if self.cisco else o.get("display current-configuration", "")

    def run_all(self, outputs: dict[str, str]) -> list[CheckResult]:
        checks = [
            self._auth001, self._auth002, self._auth003,
            self._auth004, self._auth005,
            self._pwd001, self._pwd002, self._pwd003,
            self._ssh001, self._ssh002, self._ssh003,
            self._snmp001, self._snmp002, self._snmp003,
            self._log001, self._log002, self._log003,
            self._ntp001, self._ntp002,
            self._vty001, self._vty002, self._vty003,
            self._con001, self._ban001, self._if001,
        ]
        results = []
        t0 = time.monotonic()
        for fn in checks:
            rule_name = fn.__name__
            try:
                r = fn(outputs)
                if r:
                    results.append(r)
                    log.debug("规则 %s (%s) → %s", r.rule_id, r.name, r.status)
            except Exception as e:
                log.error("规则 %s 执行异常: %s (%s)", rule_name, e, type(e).__name__)
                results.append(CheckResult(
                    rule_id=rule_name.lstrip("_").upper().replace("_", "-"),
                    name="检查异常", category="系统", severity="low",
                    status="error", expected="-", actual=str(e),
                    evidence="", fix_cisco="", fix_h3c="",
                    description=f"异常: {type(e).__name__}",
                ))
        elapsed = time.monotonic() - t0
        passed = sum(1 for r in results if r.status == "pass")
        failed = sum(1 for r in results if r.status == "fail")
        log.info("合规检查完成: %d 规则, %d 合规, %d 不合规 (%.2fs)",
                 len(results), passed, failed, elapsed)
        return results

    # ── AAA ──────────────────────────────────────────────────

    def _auth001(self, o):
        """AAA模型启用"""
        c = self.cfg(o)
        if self.cisco:
            ok = _has(c, "aaa new-model")
            ev = _lines(c, "aaa new-model")
        else:
            ok = _has_any(c, "aaa", "authentication-scheme", "domain default")
            ev = _lines(c, "aaa") or _lines(c, "domain default")
        return CheckResult("AUTH-001", "AAA模型启用", "AAA认证", "high",
            "pass" if ok else "fail",
            "启用AAA集中认证模型",
            "已启用" if ok else "未启用",
            ev, "aaa new-model",
            "aaa\n authentication-scheme default\n  authentication-mode local",
            "AAA提供集中式认证、授权和计费")

    def _auth002(self, o):
        """RADIUS/TACACS+认证服务器"""
        c = self.cfg(o)
        if self.cisco:
            ok = _has_any(c, "radius-server", "radius server", "tacacs-server", "tacacs server")
            ev = _lines(c, "radius") or _lines(c, "tacacs")
        else:
            ok = _has_any(c, "radius scheme", "hwtacacs scheme")
            ev = _lines(c, "radius scheme") or _lines(c, "hwtacacs scheme")
        return CheckResult("AUTH-002", "认证服务器配置", "AAA认证", "high",
            "pass" if ok else "fail",
            "配置RADIUS或TACACS+认证服务器",
            "已配置" if ok else "未配置",
            ev,
            "radius server RADIUS01\n address ipv4 x.x.x.x auth-port 1812 acct-port 1813\n key xxx",
            "radius scheme RADIUS01\n primary authentication x.x.x.x 1812\n key authentication cipher xxx")

    def _auth003(self, o):
        """授权配置"""
        c = self.cfg(o)
        if self.cisco:
            ok = _rx(c, r"aaa authorization")
            ev = _lines(c, "aaa authorization")
        else:
            ok = _rx(c, r"authorization-mode|authorization-scheme")
            ev = _lines(c, "authorization")
        return CheckResult("AUTH-003", "授权配置", "AAA认证", "medium",
            "pass" if ok else "fail",
            "配置命令/执行授权策略",
            "已配置" if ok else "未配置",
            ev,
            "aaa authorization exec default group radius local",
            "authorization-scheme default\n authorization-mode if-authenticated")

    def _auth004(self, o):
        """计费/审计配置"""
        c = self.cfg(o)
        if self.cisco:
            ok = _rx(c, r"aaa accounting")
            ev = _lines(c, "aaa accounting")
        else:
            ok = _rx(c, r"accounting-mode|accounting-scheme")
            ev = _lines(c, "accounting")
        return CheckResult("AUTH-004", "计费审计配置", "AAA认证", "medium",
            "pass" if ok else "fail",
            "配置操作审计/计费",
            "已配置" if ok else "未配置",
            ev,
            "aaa accounting exec default start-stop group radius",
            "accounting-scheme default\n accounting-mode radius")

    def _auth005(self, o):
        """本地用户存在性"""
        c = self.cfg(o)
        if self.cisco:
            ok = _rx(c, r"username\s+\S+\s+.*(?:secret|password|privilege)")
            ev = _lines(c, "username")
        else:
            lu = o.get("display local-user", "")
            ok = _rx(lu, r"state|service") or _rx(c, r"local-user\s+\S+\s+class")
            ev = _trunc(lu) if lu else _lines(c, "local-user")
        return CheckResult("AUTH-005", "本地用户账号", "AAA认证", "medium",
            "pass" if ok else "fail",
            "存在本地备用管理账号",
            "已配置" if ok else "未发现",
            ev,
            "username admin privilege 15 secret xxx",
            "local-user admin class manage\n password hash xxx\n service-type ssh terminal\n authorization-attribute user-role network-admin")

    # ── 密码安全 ─────────────────────────────────────────────

    def _pwd001(self, o):
        """密码加密"""
        c = self.cfg(o)
        if self.cisco:
            ok = _has(c, "service password-encryption")
            ev = _lines(c, "service password-encryption")
        else:
            ok = not _rx(c, r"password\s+simple\s+")
            ev = "(H3C默认cipher加密)" if ok else _lines(c, "password simple")
        return CheckResult("PWD-001", "密码加密存储", "密码安全", "high",
            "pass" if ok else "fail",
            "密码加密存储，禁止明文",
            "已加密" if ok else "存在明文密码",
            ev,
            "service password-encryption",
            "确保所有密码使用 cipher 加密，禁用 simple 明文")

    def _pwd002(self, o):
        """Enable Secret / Super密码"""
        c = self.cfg(o)
        if self.cisco:
            has_secret = _has(c, "enable secret")
            has_plain = _rx(c, r"enable password\s+(?!.*encrypted)")
            if has_secret and not has_plain:
                ok, actual = True, "使用enable secret"
            elif has_secret and has_plain:
                ok, actual = False, "同时存在enable password(应移除)"
            else:
                ok, actual = False, "未配置enable secret"
            ev = _lines(c, "enable")
        else:
            ok = _rx(c, r"super\s+password")
            actual = "已配置" if ok else "未配置super密码"
            ev = _lines(c, "super password")
        return CheckResult("PWD-002", "特权密码安全", "密码安全", "high",
            "pass" if ok else "fail",
            "Cisco: enable secret (非password) / H3C: super password",
            actual, ev,
            "enable secret xxx\nno enable password",
            "super password role network-admin hash xxx")

    def _pwd003(self, o):
        """密码复杂度策略"""
        c = self.cfg(o)
        if self.cisco:
            ok = _rx(c, r"security\s+passwords\s+min-length|password-policy")
            ev = _lines(c, "security passwords") or _lines(c, "password-policy")
        else:
            pc = o.get("display password-control", "")
            ok = _has_any(pc, "password composition", "password length") or _rx(c, r"password-control\s+(?:length|complexity)")
            ev = _trunc(pc) if pc.strip() else _lines(c, "password-control")
        return CheckResult("PWD-003", "密码复杂度策略", "密码安全", "medium",
            "pass" if ok else "fail",
            "强制密码最小长度和复杂度",
            "已配置" if ok else "未配置",
            ev,
            "security passwords min-length 8",
            "password-control length 8\npassword-control complexity password-complexity")

    # ── SSH ──────────────────────────────────────────────────

    def _ssh001(self, o):
        """SSH Version 2"""
        if self.cisco:
            ssh = o.get("show ip ssh", "")
            ok = _rx(ssh, r"version\s+2")
            ev = _trunc(ssh)
        else:
            ssh = o.get("display ssh server status", "")
            ok = _rx(ssh, r"version\s+2|SSH\s+server.*enable|Protocol version.*2")
            if not ok:
                ok = _rx(self.cfg(o), r"ssh\s+server\s+enable")
            ev = _trunc(ssh) if ssh.strip() else _lines(self.cfg(o), "ssh server")
        return CheckResult("SSH-001", "SSH版本2", "SSH安全", "high",
            "pass" if ok else "fail",
            "强制使用SSH v2",
            "SSH v2" if ok else "未确认SSH v2",
            ev,
            "ip ssh version 2\ncrypto key generate rsa modulus 2048",
            "ssh server enable\nssh server algorithm exchange diffie-hellman-group14-sha256")

    def _ssh002(self, o):
        """SSH超时配置"""
        if self.cisco:
            ssh = o.get("show ip ssh", "")
            m = re.search(r"timeout.*?(\d+)", ssh, re.I)
            val = int(m.group(1)) if m else None
            ok = val is not None and val <= 120
            actual = f"{val}秒" if val else "未配置"
            ev = _trunc(ssh)
        else:
            c = self.cfg(o)
            m = re.search(r"ssh\s+server\s+authentication-timeout\s+(\d+)", c, re.I)
            val = int(m.group(1)) if m else None
            ok = val is not None and val <= 120
            actual = f"{val}秒" if val else "使用默认值"
            ev = _lines(c, "ssh server")
        return CheckResult("SSH-002", "SSH认证超时", "SSH安全", "medium",
            "pass" if ok else "warning",
            "SSH认证超时 ≤ 120秒",
            actual, ev,
            "ip ssh time-out 60",
            "ssh server authentication-timeout 60")

    def _ssh003(self, o):
        """Telnet禁用"""
        c = self.cfg(o)
        if self.cisco:
            vty_section = re.findall(r"line vty.*?(?=\nline |\n!|\Z)", c, re.S | re.I)
            telnet_disabled = all("transport input ssh" in s for s in vty_section) if vty_section else False
            ok = telnet_disabled
            ev = "\n".join(_trunc(s) for s in vty_section[:3]) if vty_section else "(未找到VTY配置)"
        else:
            ui = o.get("display user-interface", "") or ""
            vty_sec = re.findall(r"VTY\s*\d.*?(?=\nVTY|\nCON|\Z)", ui, re.S | re.I)
            all_ssh = all(_rx(s, r"protocol.*ssh|protocol inbound ssh") for s in vty_sec) if vty_sec else False
            ok = all_ssh or _rx(c, r"protocol\s+inbound\s+ssh")
            ev = _trunc(ui) if ui.strip() else _lines(c, "protocol inbound")
        return CheckResult("SSH-003", "禁用Telnet", "SSH安全", "high",
            "pass" if ok else "fail",
            "VTY仅允许SSH，禁用Telnet",
            "已禁用Telnet" if ok else "Telnet可能未禁用",
            ev,
            "line vty 0 4\n transport input ssh",
            "user-interface vty 0 4\n protocol inbound ssh")

    # ── SNMP ─────────────────────────────────────────────────

    def _snmp001(self, o):
        """默认Community检查"""
        if self.cisco:
            comm = o.get("show snmp community", "")
            cfg = self.cfg(o)
        else:
            comm = o.get("display snmp-agent community", "")
            cfg = self.cfg(o)
        has_default = _has_any(comm + cfg, "community public", "community private")
        snmp_exists = _has_any(comm + cfg, "community", "snmp-agent", "snmp-server")
        if not snmp_exists:
            ok, actual = True, "未启用SNMP"
        elif has_default:
            ok, actual = False, "存在默认community(public/private)"
        else:
            ok, actual = True, "无默认community"
        ev = _trunc(comm) if comm.strip() else _lines(cfg, "community")
        return CheckResult("SNMP-001", "SNMP默认Community", "SNMP安全", "high",
            "pass" if ok else "fail",
            "不使用public/private默认community",
            actual, ev,
            "no snmp-server community public\nno snmp-server community private\nsnmp-server community <STRONG> RO",
            "undo snmp-agent community public\nundo snmp-agent community private\nsnmp-agent community read <STRONG>")

    def _snmp002(self, o):
        """SNMPv3"""
        if self.cisco:
            snmp = o.get("show snmp", "")
            cfg = self.cfg(o)
            v3 = _has_any(snmp + cfg, "snmp-server group", "snmp-server user", "v3")
            snmp_on = _has_any(snmp + cfg, "snmp-server", "community")
        else:
            ver = o.get("display snmp-agent sys-info version", "")
            cfg = self.cfg(o)
            v3 = _has_any(ver + cfg, "v3", "snmpv3")
            snmp_on = _has_any(ver + cfg, "snmp-agent", "community")
        if not snmp_on:
            status, actual = "pass", "SNMP未启用(不适用)"
        elif v3:
            status, actual = "pass", "已配置SNMPv3"
        else:
            status, actual = "warning", "未使用SNMPv3"
        ev = _trunc(o.get("show snmp", "") or o.get("display snmp-agent sys-info version", ""))
        return CheckResult("SNMP-002", "SNMPv3使用", "SNMP安全", "medium",
            status, "建议使用SNMPv3(认证+加密)", actual, ev,
            "snmp-server group GRP v3 priv\nsnmp-server user USR GRP v3 auth sha KEY priv aes 128 KEY",
            "snmp-agent sys-info version v3\nsnmp-agent group v3 GRP privacy\nsnmp-agent usm-user v3 USR GRP authentication-mode sha KEY privacy-mode aes128 KEY")

    def _snmp003(self, o):
        """SNMP ACL限制"""
        cfg = self.cfg(o)
        if self.cisco:
            ok = _rx(cfg, r"snmp-server community\s+\S+\s+\S+\s+\S+")
            ev = _lines(cfg, "snmp-server community")
        else:
            ok = _rx(cfg, r"snmp-agent community.*acl")
            ev = _lines(cfg, "snmp-agent community")
        snmp_on = _has_any(cfg, "snmp-server", "snmp-agent community")
        if not snmp_on:
            return CheckResult("SNMP-003", "SNMP ACL限制", "SNMP安全", "medium",
                "pass", "SNMP绑定ACL限制访问源", "SNMP未启用(不适用)", "", "", "")
        return CheckResult("SNMP-003", "SNMP ACL限制", "SNMP安全", "medium",
            "pass" if ok else "fail",
            "SNMP community绑定ACL",
            "已绑定ACL" if ok else "未绑定ACL",
            ev,
            "snmp-server community <STR> RO <ACL-NAME>",
            "snmp-agent community read <STR> acl <ACL-NUM>")

    # ── 日志 ─────────────────────────────────────────────────

    def _log001(self, o):
        """日志功能启用"""
        if self.cisco:
            log_out = o.get("show logging", "")
            ok = _has(log_out, "logging") and not _has(log_out, "logging: disabled")
            ev = _trunc(log_out, 300)
        else:
            ic = o.get("display info-center", "")
            cfg = self.cfg(o)
            ok = _has_any(ic, "enable", "information center") or _has(cfg, "info-center enable")
            ev = _trunc(ic, 300)
        return CheckResult("LOG-001", "日志功能启用", "日志审计", "high",
            "pass" if ok else "fail",
            "日志/信息中心已启用",
            "已启用" if ok else "未确认启用",
            ev,
            "logging on\nlogging buffered 64000",
            "info-center enable")

    def _log002(self, o):
        """远程日志服务器"""
        cfg = self.cfg(o)
        if self.cisco:
            ok = _rx(cfg, r"logging\s+(?:host\s+)?\d+\.\d+\.\d+\.\d+")
            ev = _lines(cfg, "logging host") or _lines(cfg, "logging ")
        else:
            ok = _rx(cfg, r"info-center\s+loghost\s+\d+\.\d+\.\d+\.\d+")
            ev = _lines(cfg, "loghost")
        return CheckResult("LOG-002", "远程日志服务器", "日志审计", "medium",
            "pass" if ok else "fail",
            "配置远程Syslog服务器",
            "已配置" if ok else "未配置",
            ev,
            "logging host x.x.x.x",
            "info-center loghost x.x.x.x")

    def _log003(self, o):
        """日志级别"""
        cfg = self.cfg(o)
        if self.cisco:
            m = re.search(r"logging\s+trap\s+(\w+)", cfg, re.I)
            level = m.group(1) if m else None
            good_levels = {"emergencies", "alerts", "critical", "errors",
                           "warnings", "notifications", "informational", "debugging"}
            ok = level is not None and level.lower() in good_levels
            actual = level or "未配置(默认)"
            ev = _lines(cfg, "logging trap")
        else:
            m = re.search(r"info-center\s+source.*?log\s+level\s+(\w+)", cfg, re.I)
            level = m.group(1) if m else None
            ok = level is not None
            actual = level or "使用默认级别"
            ev = _lines(cfg, "info-center source")
        return CheckResult("LOG-003", "日志级别配置", "日志审计", "low",
            "pass" if ok else "warning",
            "显式配置日志记录级别",
            actual, ev,
            "logging trap informational",
            "info-center source default channel loghost log level informational")

    # ── NTP ──────────────────────────────────────────────────

    def _ntp001(self, o):
        """NTP配置"""
        cfg = self.cfg(o)
        if self.cisco:
            ntp = o.get("show ntp status", "") + o.get("show ntp associations", "")
            ok = _has_any(ntp + cfg, "ntp server", "ntp peer", "synchronized", "configured")
            ev = _trunc(ntp, 300)
        else:
            ntp = o.get("display ntp-service status", "")
            ok = _has_any(ntp + cfg, "ntp-service", "clock is synchronized", "server")
            ev = _trunc(ntp, 300)
        return CheckResult("NTP-001", "NTP时钟同步", "NTP时钟", "medium",
            "pass" if ok else "fail",
            "配置NTP时钟同步",
            "已配置" if ok else "未配置",
            ev,
            "ntp server x.x.x.x",
            "ntp-service unicast-server x.x.x.x")

    def _ntp002(self, o):
        """NTP认证"""
        cfg = self.cfg(o)
        if self.cisco:
            ok = _has(cfg, "ntp authenticate")
            ev = _lines(cfg, "ntp auth")
        else:
            ok = _rx(cfg, r"ntp-service\s+authentication\s+enable")
            ev = _lines(cfg, "ntp-service authentication")
        return CheckResult("NTP-002", "NTP认证", "NTP时钟", "low",
            "pass" if ok else "warning",
            "NTP启用认证防止伪造",
            "已启用" if ok else "未启用",
            ev,
            "ntp authenticate\nntp authentication-key 1 md5 xxx\nntp trusted-key 1",
            "ntp-service authentication enable\nntp-service authentication-keyid 1 authentication-mode md5 cipher xxx\nntp-service reliable authentication-keyid 1")

    # ── VTY ──────────────────────────────────────────────────

    def _vty001(self, o):
        """VTY登录认证"""
        cfg = self.cfg(o)
        if self.cisco:
            vty_blocks = re.findall(r"line vty.*?(?=\nline |\n!|\Z)", cfg, re.S | re.I)
            ok = all(_has_any(b, "login authentication", "login local") for b in vty_blocks) if vty_blocks else False
            ev = "\n".join(_trunc(b, 200) for b in vty_blocks[:2])
        else:
            ui = o.get("display user-interface", "")
            ok = _rx(cfg, r"user-interface\s+vty.*?authentication-mode\s+scheme") or _rx(ui, r"Authentication.*scheme")
            ev = _trunc(ui, 300) if ui.strip() else _lines(cfg, "authentication-mode")
        return CheckResult("VTY-001", "VTY登录认证", "VTY安全", "high",
            "pass" if ok else "fail",
            "VTY线路配置认证方式",
            "已配置认证" if ok else "未确认认证",
            ev,
            "line vty 0 4\n login authentication default",
            "user-interface vty 0 4\n authentication-mode scheme")

    def _vty002(self, o):
        """VTY ACL限制"""
        cfg = self.cfg(o)
        if self.cisco:
            ok = _rx(cfg, r"line vty.*?access-class", re.S)
            ev = _lines(cfg, "access-class")
        else:
            ok = _rx(cfg, r"user-interface\s+vty.*?acl\s+\d+\s+inbound", re.S) or _rx(cfg, r"acl.*inbound")
            ev = _lines(cfg, "acl") or _lines(cfg, "inbound")
        return CheckResult("VTY-002", "VTY ACL限制", "VTY安全", "medium",
            "pass" if ok else "fail",
            "VTY绑定ACL限制管理源IP",
            "已绑定ACL" if ok else "未绑定ACL",
            ev,
            "line vty 0 4\n access-class VTY-ACL in",
            "user-interface vty 0 4\n acl 2001 inbound")

    def _vty003(self, o):
        """VTY超时"""
        cfg = self.cfg(o)
        if self.cisco:
            m = re.search(r"line vty.*?exec-timeout\s+(\d+)\s+(\d+)?", cfg, re.S | re.I)
            if m:
                mins = int(m.group(1))
                ok = 0 < mins <= 15
                actual = f"{mins}分钟"
            else:
                ok, actual = False, "未配置(默认无超时)"
            ev = _lines(cfg, "exec-timeout")
        else:
            m = re.search(r"idle-timeout\s+(\d+)", cfg, re.I)
            if m:
                mins = int(m.group(1))
                ok = 0 < mins <= 15
                actual = f"{mins}分钟"
            else:
                ok, actual = False, "未配置或使用默认值"
            ev = _lines(cfg, "idle-timeout")
        return CheckResult("VTY-003", "VTY会话超时", "VTY安全", "medium",
            "pass" if ok else "fail",
            "VTY空闲超时 ≤ 15分钟",
            actual, ev,
            "line vty 0 4\n exec-timeout 10 0",
            "user-interface vty 0 4\n idle-timeout 10 0")

    # ── Console & Banner & Interface ─────────────────────────

    def _con001(self, o):
        """Console超时"""
        cfg = self.cfg(o)
        if self.cisco:
            con = re.search(r"line con.*?exec-timeout\s+(\d+)", cfg, re.S | re.I)
            if con:
                mins = int(con.group(1))
                ok = 0 < mins <= 15
                actual = f"{mins}分钟"
            else:
                ok, actual = False, "未配置"
            ev = _lines(cfg, "line con") or _lines(cfg, "exec-timeout")
        else:
            m = re.search(r"user-interface\s+con.*?idle-timeout\s+(\d+)", cfg, re.S | re.I)
            if m:
                mins = int(m.group(1))
                ok = 0 < mins <= 15
                actual = f"{mins}分钟"
            else:
                ok, actual = False, "未配置"
            ev = _lines(cfg, "user-interface con") or _lines(cfg, "idle-timeout")
        return CheckResult("CON-001", "Console超时", "接口安全", "medium",
            "pass" if ok else "fail",
            "Console空闲超时 ≤ 15分钟",
            actual, ev,
            "line con 0\n exec-timeout 10 0",
            "user-interface con 0\n idle-timeout 10 0")

    def _ban001(self, o):
        """登录Banner"""
        cfg = self.cfg(o)
        if self.cisco:
            ok = _rx(cfg, r"banner\s+(login|motd)")
            ev = _lines(cfg, "banner")
        else:
            ok = _rx(cfg, r"header\s+(login|shell|incoming)")
            ev = _lines(cfg, "header")
        return CheckResult("BAN-001", "登录告警Banner", "安全策略", "low",
            "pass" if ok else "warning",
            "配置登录告警信息",
            "已配置" if ok else "未配置",
            ev,
            'banner login ^\nUnauthorized access prohibited!\n^',
            'header login %\nUnauthorized access prohibited!\n%')

    def _if001(self, o):
        """未使用接口关闭"""
        if self.cisco:
            intf = o.get("show ip interface brief", "")
            down_lines = [l for l in intf.splitlines() if _has_any(l, "down", "administratively")]
            admin_down = [l for l in down_lines if "administratively" in l.lower()]
            unshut_down = len(down_lines) - len(admin_down)
            ok = unshut_down == 0
            actual = f"{unshut_down}个down接口未shutdown" if not ok else "所有down接口已shutdown"
            ev = "\n".join(down_lines[:10])
        else:
            intf = o.get("display interface brief", "")
            down_lines = [l for l in intf.splitlines() if _has(l, "down") and not _has(l, "adm")]
            ok = len(down_lines) == 0
            actual = f"{len(down_lines)}个down接口未shutdown" if not ok else "所有down接口已shutdown"
            ev = "\n".join(down_lines[:10])
        return CheckResult("IF-001", "未用接口关闭", "接口安全", "medium",
            "pass" if ok else "warning",
            "未使用的接口应administratively shutdown",
            actual, ev,
            "interface GiX/X\n shutdown",
            "interface GiX/X/X\n shutdown")
