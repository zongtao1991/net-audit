"""SSH client for Cisco IOS / H3C Comware devices via netmiko."""

import logging
import time
from datetime import datetime
from pathlib import Path

from netmiko import (
    ConnectHandler,
    NetmikoTimeoutException,
    NetmikoAuthenticationException,
)

log = logging.getLogger(__name__)

DEVICE_TYPE_MAP = {
    "cisco_ios": "cisco_ios",
    "h3c": "hp_comware",
}


class SSHClient:
    def __init__(self, host: str, username: str, password: str,
                 device_type: str = "cisco_ios", port: int = 22,
                 enable_password: str = "", connect_timeout: int = 30,
                 command_timeout: int = 30):
        self.host = host
        self.username = username
        self.password = password
        self.device_type = device_type
        self.netmiko_type = DEVICE_TYPE_MAP.get(device_type, device_type)
        self.port = port
        self.enable_password = enable_password
        self.connect_timeout = connect_timeout
        self.command_timeout = command_timeout
        self.connection = None
        self.raw_outputs: dict[str, str] = {}
        self.hostname = host
        self._connected = False

    # ── connection ───────────────────────────────────────────

    def connect(self, retries: int = 2) -> tuple[bool, str]:
        """Connect with retry. Returns (success, message)."""
        last_err = ""
        for attempt in range(1, retries + 1):
            try:
                log.info("[%s] SSH连接 attempt %d/%d (port=%d, type=%s)",
                         self.host, attempt, retries, self.port, self.netmiko_type)
                params = dict(
                    device_type=self.netmiko_type,
                    host=self.host,
                    username=self.username,
                    password=self.password,
                    port=self.port,
                    timeout=self.connect_timeout,
                    auth_timeout=self.connect_timeout,
                    banner_timeout=self.connect_timeout,
                    conn_timeout=self.connect_timeout,
                )
                if self.enable_password:
                    params["secret"] = self.enable_password

                self.connection = ConnectHandler(**params)
                self._connected = True

                try:
                    prompt = self.connection.find_prompt()
                    self.hostname = prompt.strip().rstrip("#>")
                except Exception:
                    log.warning("[%s] 获取hostname失败，使用IP", self.host)

                log.info("[%s] 连接成功 hostname=%s", self.host, self.hostname)
                return True, f"连接成功 ({self.hostname})"

            except NetmikoAuthenticationException as e:
                log.error("[%s] 认证失败: %s", self.host, e)
                return False, "认证失败：用户名或密码错误"

            except NetmikoTimeoutException as e:
                last_err = f"连接超时：{self.host}:{self.port}"
                log.warning("[%s] 超时 attempt %d: %s", self.host, attempt, e)
                if attempt < retries:
                    time.sleep(2)

            except OSError as e:
                last_err = f"网络不可达：{str(e)}"
                log.error("[%s] 网络错误: %s", self.host, e)
                if attempt < retries:
                    time.sleep(2)

            except Exception as e:
                last_err = f"连接失败：{str(e)}"
                log.error("[%s] 未知连接错误: %s (%s)", self.host, e, type(e).__name__)
                return False, last_err

        log.error("[%s] 所有重试均失败", self.host)
        return False, last_err

    # ── command execution ────────────────────────────────────

    def execute(self, command: str) -> str:
        """Execute a single command. Returns output or error string."""
        if not self._connected or not self.connection:
            log.error("[%s] 执行命令但未连接: %s", self.host, command)
            return "[ERROR] 未连接"
        try:
            log.debug("[%s] 执行: %s", self.host, command)
            t0 = time.monotonic()
            output = self.connection.send_command(
                command, read_timeout=self.command_timeout
            )
            elapsed = time.monotonic() - t0
            log.debug("[%s] 完成: %s (%.1fs, %d chars)",
                      self.host, command, elapsed, len(output))
            self.raw_outputs[command] = output
            return output

        except NetmikoTimeoutException:
            err = f"[ERROR] 命令超时({self.command_timeout}s): {command}"
            log.warning("[%s] %s", self.host, err)
            self.raw_outputs[command] = err
            return err

        except OSError as e:
            err = f"[ERROR] 连接断开: {e}"
            log.error("[%s] 执行 %s 时连接断开: %s", self.host, command, e)
            self._connected = False
            self.raw_outputs[command] = err
            return err

        except Exception as e:
            err = f"[ERROR] {type(e).__name__}: {e}"
            log.error("[%s] 执行 %s 异常: %s", self.host, command, err)
            self.raw_outputs[command] = err
            return err

    def execute_batch(self, commands: list[str], delay: float = 0.3) -> dict[str, str]:
        """Execute commands sequentially. Stops on connection loss."""
        results = {}
        log.info("[%s] 批量执行 %d 条命令", self.host, len(commands))
        t0 = time.monotonic()
        for i, cmd in enumerate(commands, 1):
            if not self._connected:
                log.warning("[%s] 连接已断，跳过剩余 %d 条命令", self.host, len(commands) - i + 1)
                for remaining in commands[i - 1:]:
                    results[remaining] = "[ERROR] 连接已断开"
                break
            results[cmd] = self.execute(cmd)
            if i < len(commands) and delay > 0:
                time.sleep(delay)
        elapsed = time.monotonic() - t0
        log.info("[%s] 批量执行完成 (%.1fs)", self.host, elapsed)
        return results

    # ── raw output ───────────────────────────────────────────

    def save_raw(self, output_dir: str) -> str:
        """Save all raw command outputs to a text file."""
        try:
            Path(output_dir).mkdir(parents=True, exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_host = self.host.replace(".", "_")
            filename = f"{safe_host}_{ts}.txt"
            filepath = Path(output_dir) / filename

            with open(filepath, "w", encoding="utf-8") as f:
                f.write(f"{'=' * 60}\n")
                f.write(f"  设备: {self.host} ({self.hostname})\n")
                f.write(f"  类型: {self.device_type}\n")
                f.write(f"  时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"  命令数: {len(self.raw_outputs)}\n")
                f.write(f"{'=' * 60}\n\n")
                for cmd, output in self.raw_outputs.items():
                    f.write(f">>> {cmd}\n")
                    f.write(f"{'-' * 50}\n")
                    f.write(output.strip() + "\n\n")

            log.info("[%s] 原始数据已保存: %s (%d bytes)",
                     self.host, filepath, filepath.stat().st_size)
            return str(filepath)

        except Exception as e:
            log.error("[%s] 保存原始数据失败: %s", self.host, e)
            raise

    # ── cleanup ──────────────────────────────────────────────

    def disconnect(self):
        if self.connection:
            try:
                self.connection.disconnect()
                log.info("[%s] 已断开连接", self.host)
            except Exception as e:
                log.warning("[%s] 断开连接异常: %s", self.host, e)
            finally:
                self.connection = None
                self._connected = False
