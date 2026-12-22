"""Small helper for writing Excel workbooks safely (used by both reports).

Every value is written as plain text or a number, never as a formula: diffs
and logs can contain attacker-controlled text, and a cell starting with "="
would otherwise become a live formula (formula injection). Control
characters, which make a workbook unreadable, are removed.
"""
from __future__ import annotations

import re
from pathlib import Path

from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

MAX_CELL = 32767                      # Excel's limit on characters in one cell
TRUNCATED = "\n... [truncated]"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
BOLD, TITLE, MONO = Font(bold=True), Font(bold=True, size=14), Font(name="Consolas")
HEAD = PatternFill("solid", fgColor="E8EBF0")
GOOD = PatternFill("solid", fgColor="DCF3E2")
BAD = PatternFill("solid", fgColor="FBE4E4")
TOP, WRAP = Alignment(vertical="top"), Alignment(vertical="top", wrap_text=True)


def safe(value):
    """A cell value: numbers stay numbers, text is cleaned and capped."""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value is None or isinstance(value, (int, float)):
        return value
    text = ILLEGAL_CHARACTERS_RE.sub("", ANSI.sub("", str(value)).replace("\r\n", "\n"))
    if len(text) > MAX_CELL:
        text = text[:MAX_CELL - len(TRUNCATED)] + TRUNCATED
    return text


class Sheet:
    """Writes one worksheet from top to bottom, then sizes its columns."""

    def __init__(self, wb: Workbook, name: str):
        self.ws = wb.create_sheet(name)
        self.row = 1
        self.widths: dict[int, int] = {}

    def cell(self, row: int, col: int, value, font=None, fill=None, wrap: bool = False):
        """Write one value; text is always stored as text (data type "s")."""
        c = self.ws.cell(row=row, column=col)
        c.value = safe(value)
        if isinstance(c.value, str):
            c.data_type = "s"                      # literal text, never a formula
        c.alignment = WRAP if wrap else TOP
        if font:
            c.font = font
        if fill:
            c.fill = fill
        if not wrap and c.value is not None:
            longest = max(len(part) for part in str(c.value).split("\n"))
            self.widths[col] = max(self.widths.get(col, 8), min(longest + 2, 60))
        return c

    def title(self, text: str) -> None:
        """A large heading, then a blank row."""
        self.cell(self.row, 1, text, font=TITLE)
        self.row += 2

    def line(self, text: str, font=None) -> None:
        """One line of text in the first column."""
        self.cell(self.row, 1, text, font=font)
        self.row += 1

    def pairs(self, pairs) -> None:
        """Label / value rows, then a blank row."""
        for key, value in pairs:
            self.cell(self.row, 1, key, font=BOLD)
            self.cell(self.row, 2, value)
            self.row += 1
        self.row += 1

    def table(self, headers, rows, wrap: dict[int, int] | None = None,
              filters: bool = False) -> None:
        """A table; `wrap` maps a 1-based column number to a fixed wrapped width."""
        wrap = wrap or {}
        top = self.row
        for c, header in enumerate(headers, 1):
            self.cell(top, c, header, font=BOLD, fill=HEAD)
        for r, values in enumerate(rows, top + 1):
            for c, value in enumerate(values, 1):
                self.cell(r, c, value, wrap=c in wrap, font=MONO if c in wrap else None)
        for c, width in wrap.items():
            self.widths[c] = width
        if filters and rows:
            self.ws.auto_filter.ref = f"A{top}:{get_column_letter(len(headers))}{top + len(rows)}"
            self.ws.freeze_panes = f"A{top + 1}"
        self.row = top + len(rows) + 2

    def matrix(self, cm: list[list[int]], caption: str = "") -> None:
        """A 2x2 confusion matrix [[tn, fp], [fn, tp]]; correct cells green."""
        r = self.row
        for c, text in enumerate([caption, "Predicted: not vulnerable", "Predicted: vulnerable"], 1):
            self.cell(r, c, text, font=BOLD, fill=HEAD)
        for i, label in enumerate(["Actual: not vulnerable", "Actual: vulnerable"]):
            self.cell(r + 1 + i, 1, label, font=BOLD)
            for j in range(2):
                self.cell(r + 1 + i, 2 + j, cm[i][j], fill=GOOD if i == j else BAD)
        self.row = r + 4

    def finish(self) -> None:
        """Set each column's width from its widest value."""
        for col, width in self.widths.items():
            self.ws.column_dimensions[get_column_letter(col)].width = width


def save(sheets, path: str | Path, title: str) -> Path:
    """Build a workbook from (sheet name, build function) pairs and save it.

    Each build function receives a Sheet and writes into it.
    """
    wb = Workbook()
    wb.remove(wb.active)
    for name, build in sheets:
        sheet = Sheet(wb, name)
        build(sheet)
        sheet.finish()
    wb.properties.title = safe(title)
    wb.properties.creator = "VulnFix"
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(path)
    return path
