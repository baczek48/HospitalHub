"""Hospital notes ("Notatki o środowisku") — a real editor (2026-12-17,
owner: "ciężko się przewija po tym polu; chciałbym otworzyć je w odrębnym
okienku do łatwego przeglądu i edycji, z narzędziami tekstowymi").

* :class:`NotesEdit` — the text field itself; the small one in the
  hospital view is one too.  It marks headings (``# …``), list markers, IP
  addresses, links (Ctrl+click opens them), TODO/UWAGA and dates; Enter
  continues a list; Tab / Shift+Tab indent the selected lines; Alt+↑/↓ move
  them; Ctrl+D duplicates; Ctrl+wheel zooms; line numbers when asked.
* :class:`FindBar` — Ctrl+F: every match marked, "3 z 12"; Ctrl+H: replace.
* :class:`NotesEditor` — toolbar, find bar, sections (the ``#`` headings, a
  click jumps there), the editor and a status line.
* :class:`NotesWindow` — the hospital view's separate window: what is
  typed goes to the hospital at once, like in the small field.

The notes stay plain text — nothing here changes what is stored.
"""

from __future__ import annotations

import re
from datetime import datetime

from PyQt6.QtCore import QEvent, QRect, QSize, Qt, QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import (
    QAction, QColor, QDesktopServices, QFont, QKeySequence, QPainter,
    QSyntaxHighlighter, QTextCharFormat, QTextCursor, QTextDocument, QTextFormat,
)
from PyQt6.QtWidgets import (
    QDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QMenu, QPlainTextEdit, QPushButton, QSplitter, QTextEdit, QToolButton,
    QVBoxLayout, QWidget,
)

INDENT = "  "
HEADING_RE = re.compile(r"^\s*(#{1,6})\s+(\S.*?)\s*#*\s*$|^\s*={2,}\s*(\S.*?)\s*={2,}\s*$")
LIST_RE = re.compile(r"^(\s*)(?:([-*•])|(\d+)([.)])|(\[[ xX]\]))(\s+)")
# An address, not a version: no leading zeros ("6.10.07.75" is a version).
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IP_RE = re.compile(rf"(?<![\d.])(?:{_OCTET}\.){{3}}{_OCTET}(?::\d{{1,5}})?(?![\d.]*\d)")
URL_RE = re.compile(r"\b(?:https?://|ftp://|www\.)[^\s<>\"']+[^\s<>\"'.,;:!?)\]]", re.I)
KEYWORD_RE = re.compile(r"\b(?:TODO|UWAGA|WAŻNE|PILNE|NIE RUSZAĆ|NIE RUSZAC)\b|!{2,}")
DATE_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2})?\b|\b\d{1,2}\.\d{1,2}\.\d{4}\b")


def _paint(hexcolor: str) -> QColor:
    from ui import theme
    return QColor(theme.paint(hexcolor))


def heading_of(line: str) -> str | None:
    """The section title when `line` is a heading (``# x`` or ``== x ==``)."""
    m = HEADING_RE.match(line)
    if not m:
        return None
    return (m.group(2) or m.group(3) or "").strip() or None


def headings(text: str) -> list[tuple[int, int, str]]:
    """(line number from 0, level, title) of every heading."""
    out = []
    for i, line in enumerate(text.split("\n")):
        title = heading_of(line)
        if title:
            m = re.match(r"^\s*(#{1,6})", line)
            out.append((i, len(m.group(1)) if m else 1, title))
    return out


# ══════════════════════════════════════════════════════════════════════════
# Line operations — pure functions on a list of lines (tested alone)
# ══════════════════════════════════════════════════════════════════════════

def indent_lines(lines: list[str]) -> list[str]:
    return [INDENT + ln if ln.strip() else ln for ln in lines]


def outdent_lines(lines: list[str]) -> list[str]:
    out = []
    for ln in lines:
        if ln.startswith(INDENT):
            ln = ln[len(INDENT):]
        elif ln.startswith(("\t", " ")):
            ln = ln[1:]
        out.append(ln)
    return out


def toggle_bullets(lines: list[str]) -> list[str]:
    """"- " before every non-empty line; when all have a marker — off."""
    filled = [ln for ln in lines if ln.strip()]
    if filled and all(LIST_RE.match(ln) for ln in filled):
        return [LIST_RE.sub(lambda m: m.group(1), ln, count=1) for ln in lines]
    out = []
    for ln in lines:
        if not ln.strip() or LIST_RE.match(ln):
            out.append(ln)
            continue
        lead = ln[:len(ln) - len(ln.lstrip())]
        out.append(f"{lead}- {ln.lstrip()}")
    return out


def toggle_heading(lines: list[str]) -> list[str]:
    filled = [ln for ln in lines if ln.strip()]
    if filled and all(re.match(r"^\s*#{1,6}\s", ln) for ln in filled):
        return [re.sub(r"^(\s*)#{1,6}\s+", r"\1", ln, count=1) for ln in lines]
    return [re.sub(r"^(\s*)", r"\1# ", ln, count=1) if ln.strip()
            and not re.match(r"^\s*#{1,6}\s", ln) else ln for ln in lines]


def sort_lines(lines: list[str]) -> list[str]:
    return sorted(lines, key=lambda s: (s.strip() == "", s.strip().casefold()))


def unique_lines(lines: list[str]) -> list[str]:
    seen, out = set(), []
    for ln in lines:
        key = ln.strip()
        if key and key in seen:
            continue
        seen.add(key)
        out.append(ln)
    return out


def trim_lines(lines: list[str]) -> list[str]:
    return [ln.rstrip() for ln in lines]


def drop_empty_lines(lines: list[str]) -> list[str]:
    return [ln for ln in lines if ln.strip()]


def next_list_prefix(line: str) -> tuple[str, bool] | None:
    """What a new line after list item `line` starts with, and whether the
    item was empty (Enter on an empty item ends the list)."""
    m = LIST_RE.match(line)
    if not m:
        return None
    lead, bullet, num, delim, box, gap = m.groups()
    empty = not line[m.end():].strip()
    if bullet:
        nxt = bullet
    elif num:
        nxt = f"{int(num) + 1}{delim}"
    else:
        nxt = "[ ]"
    return f"{lead}{nxt}{gap}", empty


# ══════════════════════════════════════════════════════════════════════════
# The field
# ══════════════════════════════════════════════════════════════════════════

class NotesHighlighter(QSyntaxHighlighter):
    def highlightBlock(self, text: str) -> None:
        if heading_of(text):
            fmt = QTextCharFormat()
            fmt.setForeground(_paint("#58a6ff"))
            fmt.setFontWeight(QFont.Weight.Bold)
            self.setFormat(0, len(text), fmt)
            return
        m = LIST_RE.match(text)
        if m:
            fmt = QTextCharFormat()
            fmt.setForeground(_paint("#58a6ff"))
            fmt.setFontWeight(QFont.Weight.Bold)
            self.setFormat(len(m.group(1)), m.end() - len(m.group(1)), fmt)
        for rx, color, extra in ((DATE_RE, "#8b949e", None), (IP_RE, "#7ee787", None),
                                 (KEYWORD_RE, "#d29922", "bold"), (URL_RE, "#58a6ff", "link")):
            for hit in rx.finditer(text):
                fmt = QTextCharFormat()
                fmt.setForeground(_paint(color))
                if extra == "bold":
                    fmt.setFontWeight(QFont.Weight.Bold)
                elif extra == "link":
                    fmt.setFontUnderline(True)
                self.setFormat(hit.start(), hit.end() - hit.start(), fmt)


class _LineNumbers(QWidget):
    def __init__(self, edit: "NotesEdit"):
        super().__init__(edit)
        self._edit = edit

    def sizeHint(self) -> QSize:
        return QSize(self._edit.number_width(), 0)

    def paintEvent(self, ev) -> None:
        self._edit.paint_numbers(self, ev)


class NotesEdit(QPlainTextEdit):
    """The notes field — see the module docstring."""

    zoomed = pyqtSignal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._hl = NotesHighlighter(self.document())
        self._numbers = _LineNumbers(self)
        self._numbers_on = False
        self._marks: list = []                 # the find bar's matches
        self._zoom = 0
        self.setTabChangesFocus(False)
        self.setMouseTracking(True)
        self.blockCountChanged.connect(self._update_margin)
        self.updateRequest.connect(self._update_numbers)
        self.cursorPositionChanged.connect(self._update_selections)
        self._update_margin()

    # -- line numbers ------------------------------------------------------------

    def set_line_numbers(self, on: bool) -> None:
        self._numbers_on = on
        self._numbers.setVisible(on)
        self._update_margin()

    def line_numbers(self) -> bool:
        return self._numbers_on

    def number_width(self) -> int:
        if not self._numbers_on:
            return 0
        digits = max(2, len(str(max(1, self.blockCount()))))
        return 12 + self.fontMetrics().horizontalAdvance("9") * digits

    def _update_margin(self, *_):
        self.setViewportMargins(self.number_width(), 0, 0, 0)

    def _update_numbers(self, rect, dy):
        if not self._numbers_on:
            return
        if dy:
            self._numbers.scroll(0, dy)
        else:
            self._numbers.update(0, rect.y(), self._numbers.width(), rect.height())
        if rect.contains(self.viewport().rect()):
            self._update_margin()

    def resizeEvent(self, ev) -> None:
        super().resizeEvent(ev)
        cr = self.contentsRect()
        self._numbers.setGeometry(QRect(cr.left(), cr.top(), self.number_width(), cr.height()))

    def paint_numbers(self, widget, ev) -> None:
        p = QPainter(widget)
        p.fillRect(ev.rect(), _paint("#161b22"))
        block = self.firstVisibleBlock()
        number = block.blockNumber()
        top = round(self.blockBoundingGeometry(block).translated(self.contentOffset()).top())
        bottom = top + round(self.blockBoundingRect(block).height())
        current = self.textCursor().blockNumber()
        h = self.fontMetrics().height()
        while block.isValid() and top <= ev.rect().bottom():
            if block.isVisible() and bottom >= ev.rect().top():
                p.setPen(_paint("#c9d1d9" if number == current else "#484f58"))
                p.drawText(0, top, widget.width() - 6, h, Qt.AlignmentFlag.AlignRight,
                           str(number + 1))
            block = block.next()
            top = bottom
            bottom = top + round(self.blockBoundingRect(block).height())
            number += 1
        p.end()

    # -- marks: the current line and the find bar's matches ------------------------

    def set_marks(self, cursors: list) -> None:
        self._marks = cursors
        self._update_selections()

    def _update_selections(self) -> None:
        sels = []
        if self._numbers_on or self.property("current_line"):
            line = QTextEdit.ExtraSelection()
            line.format.setBackground(_paint("#161b22"))
            line.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
            line.cursor = self.textCursor()
            line.cursor.clearSelection()
            sels.append(line)
        for cur in self._marks:
            sel = QTextEdit.ExtraSelection()
            sel.format.setBackground(_paint("#2a2515"))
            sel.format.setForeground(_paint("#e2b340"))
            sel.cursor = cur
            sels.append(sel)
        self.setExtraSelections(sels)
        if self._numbers_on:
            self._numbers.update()

    # -- zoom -----------------------------------------------------------------------

    def zoom(self) -> int:
        return self._zoom

    def set_zoom(self, steps: int) -> None:
        steps = max(-4, min(12, steps))
        if steps > self._zoom:
            self.zoomIn(steps - self._zoom)
        elif steps < self._zoom:
            self.zoomOut(self._zoom - steps)
        self._zoom = steps
        self._update_margin()
        self.zoomed.emit(steps)

    def wheelEvent(self, ev) -> None:
        if ev.modifiers() & Qt.KeyboardModifier.ControlModifier:
            self.set_zoom(self._zoom + (1 if ev.angleDelta().y() > 0 else -1))
            ev.accept()
            return
        super().wheelEvent(ev)

    # -- links ------------------------------------------------------------------------

    def url_at(self, pos) -> str | None:
        cur = self.cursorForPosition(pos)
        text, col = cur.block().text(), cur.positionInBlock()
        for hit in URL_RE.finditer(text):
            if hit.start() <= col <= hit.end():
                url = hit.group(0)
                return url if "://" in url else "http://" + url
        return None

    def mouseMoveEvent(self, ev) -> None:
        super().mouseMoveEvent(ev)
        ctrl = ev.modifiers() & Qt.KeyboardModifier.ControlModifier
        self.viewport().setCursor(Qt.CursorShape.PointingHandCursor
                                  if ctrl and self.url_at(ev.position().toPoint())
                                  else Qt.CursorShape.IBeamCursor)

    def mouseReleaseEvent(self, ev) -> None:
        if ev.button() == Qt.MouseButton.LeftButton \
                and ev.modifiers() & Qt.KeyboardModifier.ControlModifier:
            url = self.url_at(ev.position().toPoint())
            if url:
                QDesktopServices.openUrl(QUrl(url))
                ev.accept()
                return
        super().mouseReleaseEvent(ev)

    def contextMenuEvent(self, ev) -> None:
        menu = self.createStandardContextMenu()
        url = self.url_at(ev.pos())
        if url:
            menu.insertSeparator(menu.actions()[0] if menu.actions() else None)
            act = QAction(f"Otwórz link: {url[:60]}", menu)
            act.triggered.connect(lambda: QDesktopServices.openUrl(QUrl(url)))
            menu.insertAction(menu.actions()[0], act)
        extra = self.property("extra_menu")
        if callable(extra):
            extra(menu)
        menu.exec(ev.globalPos())

    # -- lines ---------------------------------------------------------------------------

    def _line_span(self) -> tuple[int, int]:
        """First and last block number of the selection (or the cursor's line);
        a selection ending at the start of a line does not take that line."""
        cur = self.textCursor()
        doc = self.document()
        a, b = sorted((cur.anchor(), cur.position()))
        first = doc.findBlock(a).blockNumber()
        last_block = doc.findBlock(b)
        last = last_block.blockNumber()
        if cur.hasSelection() and last > first and b == last_block.position():
            last -= 1
        return first, last

    def selected_lines(self) -> list[str]:
        first, last = self._line_span()
        doc = self.document()
        return [doc.findBlockByNumber(i).text() for i in range(first, last + 1)]

    def replace_lines(self, fn, whole_if_none: bool = False) -> None:
        """Lines of the selection (or the line, or — `whole_if_none` — the
        whole text) → fn(lines); one undo step; the result stays selected."""
        doc = self.document()
        cur = self.textCursor()
        if whole_if_none and not cur.hasSelection():
            first, last = 0, doc.blockCount() - 1
        else:
            first, last = self._line_span()
        lines = [doc.findBlockByNumber(i).text() for i in range(first, last + 1)]
        new = fn(list(lines))
        if new == lines:
            return
        start = doc.findBlockByNumber(first).position()
        end_block = doc.findBlockByNumber(last)
        end = end_block.position() + end_block.length() - 1
        edit = QTextCursor(doc)
        edit.beginEditBlock()
        edit.setPosition(start)
        edit.setPosition(end, QTextCursor.MoveMode.KeepAnchor)
        text = "\n".join(new)
        edit.insertText(text)
        edit.endEditBlock()
        sel = QTextCursor(doc)
        sel.setPosition(start)
        sel.setPosition(start + len(text), QTextCursor.MoveMode.KeepAnchor)
        self.setTextCursor(sel)

    def move_lines(self, down: bool) -> None:
        doc = self.document()
        first, last = self._line_span()
        if (down and last >= doc.blockCount() - 1) or (not down and first == 0):
            return
        lines = [doc.findBlockByNumber(i).text() for i in range(first, last + 1)]
        other = doc.findBlockByNumber(last + 1 if down else first - 1).text()
        lo, hi = (first, last + 1) if down else (first - 1, last)
        start = doc.findBlockByNumber(lo).position()
        end_block = doc.findBlockByNumber(hi)
        end = end_block.position() + end_block.length() - 1
        new = [other] + lines if down else lines + [other]
        edit = QTextCursor(doc)
        edit.beginEditBlock()
        edit.setPosition(start)
        edit.setPosition(end, QTextCursor.MoveMode.KeepAnchor)
        edit.insertText("\n".join(new))
        edit.endEditBlock()
        moved_first = first + (1 if down else -1)
        a = doc.findBlockByNumber(moved_first).position()
        z_block = doc.findBlockByNumber(moved_first + len(lines) - 1)
        sel = QTextCursor(doc)
        sel.setPosition(a)
        sel.setPosition(z_block.position() + z_block.length() - 1, QTextCursor.MoveMode.KeepAnchor)
        self.setTextCursor(sel)

    def duplicate(self) -> None:
        cur = self.textCursor()
        doc = self.document()
        a, b = cur.selectionStart(), cur.selectionEnd()
        whole = (cur.hasSelection() and a == doc.findBlock(a).position()
                 and b == doc.findBlock(b).position() + doc.findBlock(b).length() - 1)
        if cur.hasSelection() and "\u2029" not in cur.selectedText() and not whole:
            # A part of a line: that text once more, right after it.
            text = cur.selectedText()
            pos = cur.selectionEnd()
            cur.setPosition(pos)
            cur.insertText(text)
            return
        doc = self.document()
        first, last = self._line_span()
        lines = [doc.findBlockByNumber(i).text() for i in range(first, last + 1)]
        end_block = doc.findBlockByNumber(last)
        edit = QTextCursor(doc)
        edit.setPosition(end_block.position() + end_block.length() - 1)
        edit.insertText("\n" + "\n".join(lines))

    def insert_date(self) -> None:
        self.textCursor().insertText(datetime.now().strftime("%Y-%m-%d %H:%M") + " ")

    # -- keys -------------------------------------------------------------------------------

    def keyPressEvent(self, ev) -> None:
        key, mods = ev.key(), ev.modifiers()
        ctrl = mods & Qt.KeyboardModifier.ControlModifier
        shift = mods & Qt.KeyboardModifier.ShiftModifier
        alt = mods & Qt.KeyboardModifier.AltModifier
        cur = self.textCursor()
        if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and not (ctrl or shift or alt) \
                and not self.isReadOnly():
            line = cur.block().text()
            nxt = next_list_prefix(line)
            if nxt is not None and not cur.hasSelection():
                prefix, empty = nxt
                if empty and cur.positionInBlock() >= len(line.rstrip()):
                    # Enter on an empty item: the list ends here.
                    cur.beginEditBlock()
                    cur.movePosition(QTextCursor.MoveOperation.StartOfBlock)
                    cur.movePosition(QTextCursor.MoveOperation.EndOfBlock,
                                     QTextCursor.MoveMode.KeepAnchor)
                    cur.insertText("")
                    cur.endEditBlock()
                    return
                cur.insertText("\n" + prefix)
                self.ensureCursorVisible()
                return
            lead = line[:len(line) - len(line.lstrip())]
            if lead and not cur.hasSelection():
                cur.insertText("\n" + lead[:cur.positionInBlock()])
                self.ensureCursorVisible()
                return
        if key == Qt.Key.Key_Tab and not ctrl and not self.isReadOnly() and \
                cur.hasSelection() and "\u2029" in cur.selectedText():
            self.replace_lines(indent_lines)
            return
        if key == Qt.Key.Key_Backtab and not self.isReadOnly():
            self.replace_lines(outdent_lines)
            return
        if alt and key in (Qt.Key.Key_Up, Qt.Key.Key_Down) and not self.isReadOnly():
            self.move_lines(key == Qt.Key.Key_Down)
            return
        if ctrl and not shift and key == Qt.Key.Key_D and not self.isReadOnly():
            self.duplicate()
            return
        if ctrl and key in (Qt.Key.Key_Plus, Qt.Key.Key_Equal):
            self.set_zoom(self._zoom + 1)
            return
        if ctrl and key == Qt.Key.Key_Minus:
            self.set_zoom(self._zoom - 1)
            return
        if ctrl and key == Qt.Key.Key_0:
            self.set_zoom(0)
            return
        super().keyPressEvent(ev)


# ══════════════════════════════════════════════════════════════════════════
# Find / replace
# ══════════════════════════════════════════════════════════════════════════

_BAR_STYLE = """
QFrame#notesFind { background: #161b22; border: 1px solid #30363d; border-radius: 8px; }
QLineEdit { background: #0d1117; color: #e6edf3; border: 1px solid #30363d;
            border-radius: 6px; padding: 4px 6px; }
QLineEdit:focus { border-color: #1f6feb; }
QLabel#findCount { color: #8b949e; font-size: 11px; }
QLabel#findCount[none="true"] { color: #f85149; }
"""


def _tool(icon_name: str, tip: str, *, checkable: bool = False, text: str = "") -> QToolButton:
    from ui.icons import icon
    b = QToolButton()
    b.setObjectName("notesTool")
    b.setIcon(icon(icon_name, "#c9d1d9", "#e6edf3", on="#58a6ff"))
    b.setIconSize(QSize(16, 16))
    b.setToolTip(tip)
    b.setCheckable(checkable)
    b.setAutoRaise(True)
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    b.setFocusPolicy(Qt.FocusPolicy.NoFocus)
    if text:
        b.setText(text)
        b.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
    return b


class FindBar(QFrame):
    """Find (and replace) in a :class:`NotesEdit`."""

    def __init__(self, edit: NotesEdit, parent=None):
        super().__init__(parent)
        self._edit = edit
        self.setObjectName("notesFind")
        self.setStyleSheet(_BAR_STYLE)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 6, 8, 6)
        lay.setSpacing(4)
        row = QHBoxLayout()
        row.setSpacing(4)
        self.find = QLineEdit()
        self.find.setPlaceholderText("Szukaj w notatkach…")
        self.find.setClearButtonEnabled(True)
        row.addWidget(self.find, 1)
        self.count = QLabel("")
        self.count.setObjectName("findCount")
        self.count.setMinimumWidth(60)
        row.addWidget(self.count)
        self.case = QToolButton()
        self.case.setObjectName("notesTool")
        self.case.setText("Aa")
        self.case.setCheckable(True)
        self.case.setToolTip("Rozróżniaj wielkość liter")
        self.case.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.case.setCursor(Qt.CursorShape.PointingHandCursor)
        row.addWidget(self.case)
        self.prev = _tool("up", "Poprzednie (Shift+Enter, Shift+F3)")
        self.next = _tool("chevron-down", "Następne (Enter, F3)")
        row.addWidget(self.prev)
        row.addWidget(self.next)
        self.toggle_replace = _tool("replace", "Zamień (Ctrl+H)", checkable=True)
        row.addWidget(self.toggle_replace)
        close = _tool("close", "Zamknij (Esc)")
        close.clicked.connect(self.close_bar)
        row.addWidget(close)
        lay.addLayout(row)
        self._replace_row = QWidget()
        rr = QHBoxLayout(self._replace_row)
        rr.setContentsMargins(0, 0, 0, 0)
        rr.setSpacing(4)
        self.replace = QLineEdit()
        self.replace.setPlaceholderText("Zamień na…")
        rr.addWidget(self.replace, 1)
        self.btn_one = QPushButton("Zamień")
        self.btn_all = QPushButton("Zamień wszystkie")
        for b in (self.btn_one, self.btn_all):
            b.setStyleSheet("QPushButton { background: #21262d; color: #c9d1d9; border: 1px solid "
                            "#30363d; border-radius: 6px; padding: 4px 10px; }"
                            "QPushButton:hover { border-color: #1f6feb; }"
                            "QPushButton:disabled { color: #484f58; }")
            rr.addWidget(b)
        self._replace_row.hide()
        lay.addWidget(self._replace_row)

        self.find.textChanged.connect(lambda _t: self.refresh(jump=True))
        self.case.toggled.connect(lambda _c: self.refresh(jump=True))
        self.next.clicked.connect(lambda: self.step(True))
        self.prev.clicked.connect(lambda: self.step(False))
        self.toggle_replace.toggled.connect(self._show_replace)
        self.btn_one.clicked.connect(self.replace_one)
        self.btn_all.clicked.connect(self.replace_all)
        self.find.installEventFilter(self)
        self.replace.installEventFilter(self)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(200)
        self._timer.timeout.connect(lambda: self.refresh(jump=False))
        edit.textChanged.connect(lambda: self.isVisible() and self._timer.start())
        self.hide()

    # -- open / close ------------------------------------------------------------------

    def open_bar(self, replace: bool = False) -> None:
        cur = self._edit.textCursor()
        if cur.hasSelection() and "\u2029" not in cur.selectedText():
            self.find.setText(cur.selectedText())
        self.show()
        self.toggle_replace.setChecked(replace)
        (self.replace if replace and self.find.text() else self.find).setFocus()
        self.find.selectAll()
        self.refresh(jump=False)

    def close_bar(self) -> None:
        self.hide()
        self._edit.set_marks([])
        self._edit.setFocus()

    def _show_replace(self, on: bool) -> None:
        self._replace_row.setVisible(on)
        self.btn_one.setEnabled(not self._edit.isReadOnly())
        self.btn_all.setEnabled(not self._edit.isReadOnly())

    def eventFilter(self, obj, ev) -> bool:
        if ev.type() == QEvent.Type.KeyPress:
            if ev.key() == Qt.Key.Key_Escape:
                self.close_bar()
                return True
            if ev.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                if obj is self.replace:
                    self.replace_one()
                else:
                    self.step(not ev.modifiers() & Qt.KeyboardModifier.ShiftModifier)
                return True
        return super().eventFilter(obj, ev)

    # -- matches ----------------------------------------------------------------------------

    def _flags(self) -> QTextDocument.FindFlag:
        return QTextDocument.FindFlag.FindCaseSensitively if self.case.isChecked() \
            else QTextDocument.FindFlag(0)

    def matches(self) -> list:
        needle = self.find.text()
        if not needle:
            return []
        doc = self._edit.document()
        out, cur = [], QTextCursor(doc)
        while len(out) < 5000:
            cur = doc.find(needle, cur, self._flags())
            if cur.isNull():
                break
            out.append(QTextCursor(cur))
        return out

    def refresh(self, jump: bool) -> None:
        hits = self.matches()
        self._edit.set_marks(hits)
        if jump and hits:
            here = self._edit.textCursor().selectionStart()
            target = next((h for h in hits if h.selectionStart() >= here), hits[0])
            self._edit.setTextCursor(target)
            self._edit.centerCursor()
        self._show_count(hits)

    def _show_count(self, hits) -> None:
        if not self.find.text():
            self.count.setText("")
        elif not hits:
            self.count.setText("brak")
        else:
            cur = self._edit.textCursor()
            idx = next((i for i, h in enumerate(hits)
                        if h.selectionStart() == cur.selectionStart()
                        and h.selectionEnd() == cur.selectionEnd()), None)
            self.count.setText(f"{idx + 1} z {len(hits)}" if idx is not None else f"{len(hits)}")
        none = bool(self.find.text()) and not hits
        if bool(self.count.property("none")) != none:
            self.count.setProperty("none", none)
            self.count.style().unpolish(self.count)
            self.count.style().polish(self.count)

    def step(self, forward: bool = True) -> None:
        if not self.isVisible():
            self.open_bar()
            return
        hits = self.matches()
        if not hits:
            self._show_count(hits)
            return
        cur = self._edit.textCursor()
        if forward:
            target = next((h for h in hits if h.selectionStart() >= cur.selectionEnd()), hits[0])
        else:
            target = next((h for h in reversed(hits) if h.selectionEnd() <= cur.selectionStart()),
                          hits[-1])
        self._edit.setTextCursor(target)
        self._edit.centerCursor()
        self._edit.set_marks(hits)
        self._show_count(hits)

    def replace_one(self) -> None:
        if self._edit.isReadOnly() or not self.find.text():
            return
        cur = self._edit.textCursor()
        same = (cur.selectedText() == self.find.text() if self.case.isChecked()
                else cur.selectedText().casefold() == self.find.text().casefold())
        if cur.hasSelection() and same:
            cur.insertText(self.replace.text())
        self.step(True)

    def replace_all(self) -> int:
        if self._edit.isReadOnly():
            return 0
        hits = self.matches()
        if not hits:
            return 0
        edit = QTextCursor(self._edit.document())
        edit.beginEditBlock()
        for h in reversed(hits):          # from the end: positions stay valid
            h.insertText(self.replace.text())
        edit.endEditBlock()
        self.refresh(jump=False)
        self.count.setText(f"zamieniono {len(hits)}")
        return len(hits)


# ══════════════════════════════════════════════════════════════════════════
# The editor: toolbar + find + sections + field + status
# ══════════════════════════════════════════════════════════════════════════

EDITOR_STYLE = """
QWidget#notesEditor { background: #0d1117; }
QFrame#notesBar { background: #161b22; border: 1px solid #30363d; border-radius: 8px; }
QToolButton#notesTool { background: transparent; color: #c9d1d9; border: 1px solid transparent;
                        border-radius: 6px; padding: 4px; font-size: 11px; }
QToolButton#notesTool:hover { background: #21262d; border-color: #30363d; }
QToolButton#notesTool:checked { background: #1f2a4a; border-color: #1f6feb; color: #58a6ff; }
QToolButton#notesTool::menu-indicator { image: none; width: 0px; }
QFrame#notesSep { background: #30363d; }
QPlainTextEdit#notesText { background: #0d1117; color: #c9d1d9; border: 1px solid #30363d;
                           border-radius: 8px; padding: 4px 6px; font-size: 13px;
                           selection-background-color: #1f6feb; selection-color: #ffffff; }
QPlainTextEdit#notesText:focus { border-color: #1f6feb; }
QListWidget#notesOutline { background: #161b22; color: #c9d1d9; border: 1px solid #30363d;
                           border-radius: 8px; padding: 4px; font-size: 12px; outline: none; }
QListWidget#notesOutline::item { padding: 4px 6px; border-radius: 5px; }
QListWidget#notesOutline::item:hover { background: #21262d; }
QListWidget#notesOutline::item:selected { background: #1f2a4a; color: #e6edf3; }
QLabel#notesOutlineHead { color: #8b949e; font-size: 10px; font-weight: bold; padding: 2px 4px; }
QLabel#notesStatus { color: #8b949e; font-size: 11px; }
QLabel#notesHint { color: #6e7681; font-size: 11px; }
QMenu { background: #161b22; color: #c9d1d9; border: 1px solid #30363d; border-radius: 8px;
        padding: 4px; }
QMenu::item { padding: 6px 18px 6px 8px; border-radius: 5px; }
QMenu::item:selected { background: #21262d; color: #e6edf3; }
QMenu::item:disabled { color: #6e7681; }
QMenu::separator { height: 1px; background: #30363d; margin: 4px 6px; }
QMenu::indicator { width: 14px; height: 14px; }
QSplitter::handle { background: transparent; }
"""


def _plural(n: int, one: str, few: str, many: str) -> str:
    if n == 1:
        return f"1 {one}"
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return f"{n} {few}"
    return f"{n} {many}"


class NotesEditor(QWidget):
    """The whole editor; `changed` after every edit."""

    changed = pyqtSignal()

    def __init__(self, text: str = "", parent=None, *, hint: str = ""):
        super().__init__(parent)
        self.setObjectName("notesEditor")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setStyleSheet(EDITOR_STYLE)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)

        self.edit = NotesEdit()
        self.edit.setObjectName("notesText")
        self.edit.setPlaceholderText(
            "Dodatkowe informacje, specyfika środowiska, kontakty…\n\n"
            "# Nagłówek — wiersz od # to sekcja (lista po lewej)\n"
            "- punkt listy (Enter dodaje kolejny)\n"
            "Ctrl+klik otwiera link, Ctrl+F szuka, Ctrl+kółko powiększa")
        self.edit.setPlainText(text)
        self.edit.document().clearUndoRedoStacks()
        self.edit.setProperty("current_line", True)

        # Toolbar
        bar = QFrame()
        bar.setObjectName("notesBar")
        tb = QHBoxLayout(bar)
        tb.setContentsMargins(4, 3, 4, 3)
        tb.setSpacing(2)
        self._buttons: dict[str, QToolButton] = {}

        def add(key, icon_name, tip, slot, **kw):
            b = _tool(icon_name, tip, **kw)
            if slot is not None:
                b.clicked.connect(slot)
            tb.addWidget(b)
            self._buttons[key] = b
            return b

        def sep():
            line = QFrame()
            line.setObjectName("notesSep")
            line.setFixedSize(1, 18)
            tb.addWidget(line)

        e = self.edit
        add("undo", "undo", "Cofnij (Ctrl+Z)", e.undo)
        add("redo", "redo", "Ponów (Ctrl+Y)", e.redo)
        sep()
        add("find", "search", "Szukaj (Ctrl+F)", lambda: self.findbar.open_bar())
        add("replace", "replace", "Zamień (Ctrl+H)", lambda: self.findbar.open_bar(True))
        sep()
        add("heading", "heading", "Nagłówek sekcji — wiersz od „# ” (Ctrl+Shift+H)",
            lambda: e.replace_lines(toggle_heading))
        add("list", "list", "Lista punktowana — „- ” przed wierszami (Ctrl+Shift+L)",
            lambda: e.replace_lines(toggle_bullets))
        add("outdent", "outdent", "Zmniejsz wcięcie (Shift+Tab)",
            lambda: e.replace_lines(outdent_lines))
        add("indent", "indent", "Zwiększ wcięcie (Tab na zaznaczonych wierszach)",
            lambda: e.replace_lines(indent_lines))
        add("date", "clock", "Wstaw datę i godzinę (Ctrl+;)", e.insert_date)
        sep()
        tidy = add("tidy", "wand", "Porządki w wierszach (zaznaczenie albo cały tekst)", None)
        tidy.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        tm = QMenu(tidy)
        for label, fn, whole in (
                ("Sortuj wiersze A → Z", sort_lines, True),
                ("Usuń powtórzone wiersze", unique_lines, True),
                ("Usuń puste wiersze", drop_empty_lines, True),
                ("Usuń spacje na końcach wierszy", trim_lines, True),
                (None, None, None),
                ("WIELKIE LITERY", lambda ls: [x.upper() for x in ls], False),
                ("małe litery", lambda ls: [x.lower() for x in ls], False),
                (None, None, None),
                ("Przenieś wiersze w górę (Alt+↑)", "up", False),
                ("Przenieś wiersze w dół (Alt+↓)", "down", False),
                ("Powiel wiersz (Ctrl+D)", "dup", False)):
            if label is None:
                tm.addSeparator()
                continue
            act = tm.addAction(label)
            if fn == "up":
                act.triggered.connect(lambda: e.move_lines(False))
            elif fn == "down":
                act.triggered.connect(lambda: e.move_lines(True))
            elif fn == "dup":
                act.triggered.connect(e.duplicate)
            else:
                act.triggered.connect(lambda _c=False, f=fn, w=whole: e.replace_lines(f, w))
        tidy.setMenu(tm)
        add("copy", "copy", "Kopiuj całe notatki", self._copy_all)
        tb.addStretch()
        view = add("view", "eye", "Widok", None)
        view.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        vm = QMenu(view)
        self.act_wrap = vm.addAction("Zawijaj wiersze")
        self.act_wrap.setCheckable(True)
        self.act_wrap.setChecked(True)
        self.act_wrap.toggled.connect(self.set_wrap)
        self.act_numbers = vm.addAction("Numery wierszy")
        self.act_numbers.setCheckable(True)
        self.act_numbers.toggled.connect(e.set_line_numbers)
        self.act_mono = vm.addAction("Czcionka o stałej szerokości (konfiguracje, polecenia)")
        self.act_mono.setCheckable(True)
        self.act_mono.toggled.connect(self.set_mono)
        self.act_outline = vm.addAction("Sekcje z boku")
        self.act_outline.setCheckable(True)
        self.act_outline.setChecked(True)
        self.act_outline.toggled.connect(lambda _on: self._refresh_outline())
        vm.addSeparator()
        vm.addAction("Powiększ (Ctrl++)").triggered.connect(lambda: e.set_zoom(e.zoom() + 1))
        vm.addAction("Pomniejsz (Ctrl+−)").triggered.connect(lambda: e.set_zoom(e.zoom() - 1))
        vm.addAction("Zwykły rozmiar (Ctrl+0)").triggered.connect(lambda: e.set_zoom(0))
        view.setMenu(vm)
        lay.addWidget(bar)

        self.findbar = FindBar(e)
        lay.addWidget(self.findbar)

        # Sections | text
        self._split = QSplitter(Qt.Orientation.Horizontal)
        self._split.setChildrenCollapsible(False)
        side = QWidget()
        sl = QVBoxLayout(side)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(4)
        head = QLabel("SEKCJE")
        head.setObjectName("notesOutlineHead")
        sl.addWidget(head)
        self.outline = QListWidget()
        self.outline.setObjectName("notesOutline")
        self.outline.itemClicked.connect(self._jump)
        self.outline.itemActivated.connect(self._jump)
        sl.addWidget(self.outline, 1)
        self._side = side
        self._split.addWidget(side)
        self._split.addWidget(e)
        self._split.setStretchFactor(0, 0)
        self._split.setStretchFactor(1, 1)
        self._split.setSizes([190, 600])
        lay.addWidget(self._split, 1)

        foot = QHBoxLayout()
        self.status = QLabel("")
        self.status.setObjectName("notesStatus")
        foot.addWidget(self.status)
        foot.addStretch()
        self.hint = QLabel(hint)
        self.hint.setObjectName("notesHint")
        foot.addWidget(self.hint)
        lay.addLayout(foot)

        # Shortcuts of the editor (inside it only).
        for seq, slot in (("Ctrl+F", lambda: self.findbar.open_bar()),
                          ("Ctrl+H", lambda: self.findbar.open_bar(True)),
                          ("F3", lambda: self.findbar.step(True)),
                          ("Shift+F3", lambda: self.findbar.step(False)),
                          ("Ctrl+Shift+L", lambda: e.replace_lines(toggle_bullets)),
                          ("Ctrl+Shift+H", lambda: e.replace_lines(toggle_heading)),
                          ("Ctrl+;", e.insert_date)):
            act = QAction(self)
            act.setShortcut(QKeySequence(seq))
            act.setShortcutContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            act.triggered.connect(slot)
            self.addAction(act)

        self._outline_timer = QTimer(self)
        self._outline_timer.setSingleShot(True)
        self._outline_timer.setInterval(250)
        self._outline_timer.timeout.connect(self._refresh_outline)
        e.textChanged.connect(self._on_text)
        e.cursorPositionChanged.connect(self._show_status)
        e.selectionChanged.connect(self._show_status)
        e.undoAvailable.connect(self._buttons["undo"].setEnabled)
        e.redoAvailable.connect(self._buttons["redo"].setEnabled)
        self._buttons["undo"].setEnabled(False)
        self._buttons["redo"].setEnabled(False)
        self._refresh_outline()
        self._show_status()

    # -- text -----------------------------------------------------------------------------

    def text(self) -> str:
        return self.edit.toPlainText()

    def _on_text(self) -> None:
        self._outline_timer.start()
        self._show_status()
        self.changed.emit()

    def _copy_all(self) -> None:
        from PyQt6.QtWidgets import QApplication
        QApplication.clipboard().setText(self.text())
        self.status.setText("Skopiowano całe notatki do schowka.")
        QTimer.singleShot(2500, self._show_status)

    # -- view ---------------------------------------------------------------------------------

    def set_wrap(self, on: bool) -> None:
        self.edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth if on
                                  else QPlainTextEdit.LineWrapMode.NoWrap)
        if self.act_wrap.isChecked() != on:
            self.act_wrap.setChecked(on)

    def set_mono(self, on: bool) -> None:
        font = QFont(self.edit.font())
        if on:
            font.setFamilies(["Cascadia Mono", "Consolas", "Courier New"])
            font.setStyleHint(QFont.StyleHint.Monospace)
        else:
            font.setFamilies([QFont().family()])
            font.setStyleHint(QFont.StyleHint.AnyStyle)
        self.edit.setFont(font)
        if self.act_mono.isChecked() != on:
            self.act_mono.setChecked(on)

    def view_state(self) -> dict:
        return {"wrap": self.act_wrap.isChecked(), "numbers": self.act_numbers.isChecked(),
                "mono": self.act_mono.isChecked(), "outline": self.act_outline.isChecked(),
                "zoom": self.edit.zoom()}

    def apply_view(self, state: dict) -> None:
        self.act_wrap.setChecked(bool(state.get("wrap", True)))
        self.act_numbers.setChecked(bool(state.get("numbers", False)))
        self.act_mono.setChecked(bool(state.get("mono", False)))
        self.act_outline.setChecked(bool(state.get("outline", True)))
        try:
            self.edit.set_zoom(int(state.get("zoom", 0)))
        except (TypeError, ValueError):
            pass

    # -- sections ------------------------------------------------------------------------------

    def _refresh_outline(self) -> None:
        found = headings(self.text())
        self.outline.clear()
        for line, level, title in found:
            item = QListWidgetItem(("    " * (level - 1)) + title)
            item.setData(Qt.ItemDataRole.UserRole, line)
            item.setToolTip(f"Wiersz {line + 1}")
            if level == 1:
                f = item.font()
                f.setBold(True)
                item.setFont(f)
            self.outline.addItem(item)
        self._side.setVisible(self.act_outline.isChecked() and bool(found))

    def _jump(self, item: QListWidgetItem) -> None:
        block = self.edit.document().findBlockByNumber(int(item.data(Qt.ItemDataRole.UserRole)))
        if not block.isValid():
            return
        cur = QTextCursor(block)
        self.edit.setTextCursor(cur)
        # The heading at the top of the view, not somewhere in the middle.
        bar = self.edit.verticalScrollBar()
        bar.setValue(bar.maximum())
        self.edit.ensureCursorVisible()
        self.edit.setFocus()

    # -- status ---------------------------------------------------------------------------------

    def _show_status(self) -> None:
        e = self.edit
        cur = e.textCursor()
        text = e.toPlainText()
        words = len(text.split())
        parts = [f"Wiersz {cur.blockNumber() + 1}, kol. {cur.positionInBlock() + 1}",
                 _plural(e.blockCount(), "wiersz", "wiersze", "wierszy"),
                 _plural(len(text), "znak", "znaki", "znaków"),
                 _plural(words, "słowo", "słowa", "słów")]
        if cur.hasSelection():
            parts.append("zaznaczono " + _plural(len(cur.selectedText()), "znak", "znaki",
                                                  "znaków"))
        self.status.setText(" · ".join(parts))


# ══════════════════════════════════════════════════════════════════════════
# The window of the hospital view
# ══════════════════════════════════════════════════════════════════════════

class NotesWindow(QDialog):
    """A hospital's notes in their own window.  ``on_change(hospital, text)``
    as you type (a quarter of a second after the last key); ``on_save()``
    for Ctrl+S (the vault); `closed` when it goes."""

    closed = pyqtSignal(object)

    def __init__(self, parent, hospital, on_change, on_save=None):
        super().__init__(parent)
        self.hospital = hospital
        self._on_change, self._on_save = on_change, on_save
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.WindowMinMaxButtonsHint
                            | Qt.WindowType.WindowCloseButtonHint)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        self.setStyleSheet("QDialog { background: #0d1117; }"
                           "QPushButton { background: #21262d; color: #c9d1d9; border: 1px solid "
                           "#30363d; border-radius: 6px; padding: 5px 14px; }"
                           "QPushButton:hover { border-color: #1f6feb; }")
        self.update_title()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(8)
        self.editor = NotesEditor(
            hospital.notes or "",
            hint="Zmiany trafiają od razu do szpitala · vault zapisujesz Ctrl+S")
        lay.addWidget(self.editor, 1)
        row = QHBoxLayout()
        row.addStretch()
        close = QPushButton("Zamknij")
        close.clicked.connect(self.close)
        row.addWidget(close)
        lay.addLayout(row)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(250)
        self._timer.timeout.connect(self.flush)
        self.editor.changed.connect(self._timer.start)
        save = QAction(self)
        save.setShortcut(QKeySequence("Ctrl+S"))
        save.triggered.connect(self._save)
        self.addAction(save)
        self._restore()

    def update_title(self) -> None:
        self.setWindowTitle(f"Notatki o środowisku — {self.hospital.name}")

    def flush(self) -> None:
        """What was typed — to the hospital now."""
        self._timer.stop()
        text = self.editor.text()
        if text != (self.hospital.notes or ""):
            self._on_change(self.hospital, text)

    def _save(self) -> None:
        self.flush()
        if self._on_save is not None:
            self._on_save()
            self.editor.status.setText("Zapisano vault.")
            QTimer.singleShot(2500, self.editor._show_status)

    # -- size, view ------------------------------------------------------------------------

    def _restore(self) -> None:
        import config
        state = config.load_notes_view()
        self.editor.apply_view(state)
        geo = state.get("geometry")
        restored = False
        if geo:
            from PyQt6.QtCore import QByteArray
            try:
                restored = self.restoreGeometry(QByteArray.fromBase64(geo.encode("ascii")))
            except Exception:
                restored = False
        if not restored:
            self.resize(820, 620)

    def closeEvent(self, ev) -> None:
        self.flush()
        try:
            import config
            state = self.editor.view_state()
            state["geometry"] = bytes(self.saveGeometry().toBase64()).decode("ascii")
            config.save_notes_view(state)
        except Exception:
            pass
        self.closed.emit(self.hospital)
        super().closeEvent(ev)
