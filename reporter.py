"""Generate Excel compliance report from check results."""

import logging
from datetime import datetime
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

from checker import CheckResult

log = logging.getLogger(__name__)

# ── styles ───────────────────────────────────────────────────

HEADER_FILL = PatternFill("solid", fgColor="1F4E79")
HEADER_FONT = Font(name="微软雅黑", bold=True, color="FFFFFF", size=11)
PASS_FILL = PatternFill("solid", fgColor="C6EFCE")
FAIL_FILL = PatternFill("solid", fgColor="FFC7CE")
WARN_FILL = PatternFill("solid", fgColor="FFEB9C")
SKIP_FILL = PatternFill("solid", fgColor="D9D9D9")
THIN_BORDER = Border(
    left=Side(style="thin"), right=Side(style="thin"),
    top=Side(style="thin"), bottom=Side(style="thin"),
)

STATUS_MAP = {"pass": "✅ 合规", "fail": "❌ 不合规", "warning": "⚠️ 警告",
              "error": "🔧 错误", "skip": "⏭️ 跳过"}
SEVERITY_MAP = {"high": "🔴 高", "medium": "🟠 中", "low": "🟡 低"}
STATUS_FILL = {"pass": PASS_FILL, "fail": FAIL_FILL, "warning": WARN_FILL}


def _style_header(ws, row: int, ncols: int):
    for c in range(1, ncols + 1):
        cell = ws.cell(row=row, column=c)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = THIN_BORDER


def _style_row(ws, row: int, ncols: int, status: str = ""):
    fill = STATUS_FILL.get(status, SKIP_FILL)
    for c in range(1, ncols + 1):
        cell = ws.cell(row=row, column=c)
        cell.border = THIN_BORDER
        cell.alignment = Alignment(vertical="top", wrap_text=True)
    ws.cell(row=row, column=5).fill = fill


def _auto_width(ws, min_w=10, max_w=50):
    for col_cells in ws.columns:
        lengths = []
        for cell in col_cells:
            if cell.value:
                lines = str(cell.value).split("\n")
                lengths.append(max(len(l) for l in lines))
        if lengths:
            w = min(max(max(lengths) + 2, min_w), max_w)
            ws.column_dimensions[get_column_letter(col_cells[0].column)].width = w


# ── report generation ────────────────────────────────────────

def generate_report(
    device_info: dict,
    results: list[CheckResult],
    raw_file: str,
    output_dir: str,
) -> str:
    """Generate Excel report and return file path."""
    host = device_info.get("host", "unknown")
    log.info("[%s] 开始生成Excel报告 (%d条检查结果)", host, len(results))

    try:
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        wb = Workbook()

        # ── Sheet 1: 概览 ──
        try:
            ws1 = wb.active
            ws1.title = "检查概览"
            ws1.merge_cells("A1:F1")
            title_cell = ws1["A1"]
            title_cell.value = "网络设备合规性检查报告"
            title_cell.font = Font(name="微软雅黑", bold=True, size=16, color="1F4E79")
            title_cell.alignment = Alignment(horizontal="center")

            info_data = [
                ("设备IP", device_info.get("host", "")),
                ("设备名称", device_info.get("hostname", "")),
                ("设备类型", device_info.get("device_type", "")),
                ("SSH端口", device_info.get("port", 22)),
                ("检查时间", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                ("原始数据", raw_file),
            ]
            for i, (k, v) in enumerate(info_data, start=3):
                ws1.cell(row=i, column=1, value=k).font = Font(bold=True, name="微软雅黑")
                ws1.cell(row=i, column=2, value=str(v))

            total = len(results)
            passed = sum(1 for r in results if r.status == "pass")
            failed = sum(1 for r in results if r.status == "fail")
            warned = sum(1 for r in results if r.status == "warning")
            errors = total - passed - failed - warned

            row = 10
            ws1.cell(row=row, column=1, value="检查统计").font = Font(bold=True, name="微软雅黑", size=12)
            stats = [
                ("总计", total, "1F4E79"),
                ("合规", passed, "2E7D32"),
                ("不合规", failed, "C62828"),
                ("警告", warned, "F57C00"),
                ("其他", errors, "757575"),
            ]
            for i, (label, count, color) in enumerate(stats):
                c = i + 1
                ws1.cell(row=row + 1, column=c, value=label).font = Font(bold=True, color=color, name="微软雅黑")
                ws1.cell(row=row + 2, column=c, value=count).font = Font(bold=True, color=color, size=20, name="微软雅黑")
                ws1.cell(row=row + 2, column=c).alignment = Alignment(horizontal="center")

            rate = f"{passed / total * 100:.1f}%" if total else "N/A"
            ws1.cell(row=row + 4, column=1, value="合规率").font = Font(bold=True, name="微软雅黑")
            ws1.cell(row=row + 4, column=2, value=rate).font = Font(bold=True, size=14, color="1F4E79", name="微软雅黑")

            # Category breakdown
            categories: dict[str, dict[str, int]] = {}
            for r in results:
                cat = r.category
                if cat not in categories:
                    categories[cat] = {"pass": 0, "fail": 0, "warning": 0, "other": 0}
                if r.status in categories[cat]:
                    categories[cat][r.status] += 1
                else:
                    categories[cat]["other"] += 1

            row = 16
            ws1.cell(row=row, column=1, value="分类统计").font = Font(bold=True, name="微软雅黑", size=12)
            headers = ["安全域", "合规", "不合规", "警告", "合计"]
            for i, h in enumerate(headers, 1):
                ws1.cell(row=row + 1, column=i, value=h)
            _style_header(ws1, row + 1, len(headers))

            for i, (cat, counts) in enumerate(categories.items(), start=row + 2):
                ws1.cell(row=i, column=1, value=cat)
                ws1.cell(row=i, column=2, value=counts["pass"])
                ws1.cell(row=i, column=3, value=counts["fail"])
                ws1.cell(row=i, column=4, value=counts["warning"])
                ws1.cell(row=i, column=5, value=sum(counts.values()))
                for c in range(1, 6):
                    ws1.cell(row=i, column=c).border = THIN_BORDER

            _auto_width(ws1)
            log.debug("[%s] Sheet '检查概览' 完成", host)
        except Exception as e:
            log.error("[%s] 生成概览Sheet失败: %s", host, e)

        # ── Sheet 2: 检查详情 ──
        try:
            ws2 = wb.create_sheet("检查详情")
            detail_headers = ["规则ID", "检查项", "安全域", "风险等级", "结果",
                              "期望值", "实际值", "证据", "Cisco修复", "H3C修复"]
            for i, h in enumerate(detail_headers, 1):
                ws2.cell(row=1, column=i, value=h)
            _style_header(ws2, 1, len(detail_headers))

            for row_idx, r in enumerate(results, start=2):
                data = [
                    r.rule_id, r.name, r.category,
                    SEVERITY_MAP.get(r.severity, r.severity),
                    STATUS_MAP.get(r.status, r.status),
                    r.expected, r.actual,
                    r.evidence[:1000] if r.evidence else "",
                    r.fix_cisco, r.fix_h3c,
                ]
                for c, val in enumerate(data, 1):
                    ws2.cell(row=row_idx, column=c, value=val)
                _style_row(ws2, row_idx, len(detail_headers), r.status)

            _auto_width(ws2, max_w=60)
            log.debug("[%s] Sheet '检查详情' 完成", host)
        except Exception as e:
            log.error("[%s] 生成详情Sheet失败: %s", host, e)

        # ── Sheet 3: 不合规项 ──
        try:
            ws3 = wb.create_sheet("不合规项")
            fail_headers = ["规则ID", "检查项", "安全域", "风险等级", "实际值", "修复建议"]
            for i, h in enumerate(fail_headers, 1):
                ws3.cell(row=1, column=i, value=h)
            _style_header(ws3, 1, len(fail_headers))

            fail_row = 2
            dt = device_info.get("device_type", "cisco_ios")
            for r in results:
                if r.status in ("fail", "warning"):
                    fix = r.fix_cisco if dt == "cisco_ios" else r.fix_h3c
                    data = [
                        r.rule_id, r.name, r.category,
                        SEVERITY_MAP.get(r.severity, r.severity),
                        r.actual, fix,
                    ]
                    for c, val in enumerate(data, 1):
                        ws3.cell(row=fail_row, column=c, value=val)
                    _style_row(ws3, fail_row, len(fail_headers), r.status)
                    fail_row += 1

            if fail_row == 2:
                ws3.cell(row=2, column=1, value="🎉 全部合规，无不合规项")
                ws3.merge_cells("A2:F2")

            _auto_width(ws3, max_w=60)
            log.debug("[%s] Sheet '不合规项' 完成", host)
        except Exception as e:
            log.error("[%s] 生成不合规项Sheet失败: %s", host, e)

        # Save
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        host_safe = host.replace(".", "_")
        filename = f"合规报告_{host_safe}_{ts}.xlsx"
        filepath = Path(output_dir) / filename
        wb.save(str(filepath))
        log.info("[%s] Excel报告已保存: %s (%d bytes)", host, filepath, filepath.stat().st_size)
        return str(filepath)

    except Exception as e:
        log.error("[%s] Excel报告生成失败: %s (%s)", host, e, type(e).__name__)
        raise
