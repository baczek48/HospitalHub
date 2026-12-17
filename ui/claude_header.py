"""The header of "Wsparcie Claude" (2026-12-17, owner: "dostosuj fajnie
graficznie guziki na górze — przy zwężeniu karty one się chowają, napis
Wsparcie Claude też dziwnie ginie; nie ograniczaj zwężenia okna").

The header never asks for width.  It fits the width it gets, one step at a
time, from the first that fits:

0. the title, and every button with its icon and its word;
1. the tools (Na żywo, Panel, Zapamiętaj) as icons, "Zakończ" with its word;
2. every button as an icon;
3. the title shortened to "Claude";
4. only the title's mark.

The words stay in the buttons — ``text()``, tooltips and accessibility keep
them; only the button style changes.  The width of a step is counted ahead
(:meth:`HeadButton.width_for`), nothing is tried on screen, so resizing
cannot flicker or loop.
"""

from __future__ import annotations

from PyQt6.QtCore import QEvent, QRectF, QSize, Qt
from PyQt6.QtGui import QColor, QFont, QPainter
from PyQt6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QSizePolicy, QStyle, QStyleOptionToolButton,
    QToolButton, QToolTip, QWidget,
)

ACCENT = "#d97757"
ACCENT_HOVER = "#e88a6b"
AMBER = "#d29922"

#: Style of the header (inside the panel's style sheet).
HEADER_STYLE = f"""
QFrame#claudeTools {{ background: #161b22; border: 1px solid #30363d;
                      border-radius: 8px; }}
QToolButton#claudeHead, QToolButton#claudeEnd {{
    color: #c9d1d9; font-size: 11px; border-radius: 6px; padding: 3px 7px;
    border: 1px solid transparent; background: transparent; }}
QToolButton#claudeHead:hover {{ background: #21262d; }}
QToolButton#claudeHead:pressed {{ background: #30363d; }}
QToolButton#claudeHead:checked {{ background: rgba(217, 119, 87, 0.20); color: {ACCENT_HOVER};
                                  border-color: {ACCENT}; }}
QToolButton#claudeHead:disabled {{ color: #484f58; }}
QToolButton#claudeHead[accent="true"] {{ color: {ACCENT_HOVER}; }}
QToolButton#claudeHead[accent="true"]:disabled {{ color: {ACCENT_HOVER}; }}
QToolButton#claudeHead[badged="true"], QToolButton#claudeEnd[badged="true"] {{
    padding-right: 19px; }}
QToolButton#claudeEnd {{ background: #161b22; border: 1px solid #30363d;
                         border-radius: 8px; padding: 4px 9px; }}
QToolButton#claudeEnd:hover {{ border-color: #f85149; color: #ff7b72; }}
QToolButton#claudeEnd:pressed {{ background: #21262d; }}
QToolButton#claudeEnd:disabled {{ color: #484f58; }}
"""


def _repolish(widget: QWidget) -> None:
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.updateGeometry()
    widget.update()


class HeadButton(QToolButton):
    """A header button: an icon and a word, or only the icon; a small round
    badge on its corner — a number (news) or "!" (a warning)."""

    def __init__(self, text: str, icon_name: str, *, color: str = "#c9d1d9",
                 end: bool = False, checkable: bool = False, parent=None):
        super().__init__(parent)
        self.setObjectName("claudeEnd" if end else "claudeHead")
        self.setText(text)
        self.setCheckable(checkable)
        self.setAutoRaise(False)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.setIconSize(QSize(15, 15))
        self._badge = ""
        self._warning = False
        self.set_icon(icon_name, color)

    # -- look ------------------------------------------------------------------

    def set_icon(self, name: str, color: str = "#c9d1d9", *, active: str | None = None,
                 on: str | None = None, disabled: str | None = None) -> None:
        from ui.icons import icon
        self.setIcon(icon(name, color, active, on=on, disabled=disabled))

    def set_accent(self, on: bool) -> None:
        """The word in the accent colour (a linked panel, a saved thread)."""
        if bool(self.property("accent")) != on:
            self.setProperty("accent", on)
            _repolish(self)

    def iconic(self) -> bool:
        return self.toolButtonStyle() == Qt.ToolButtonStyle.ToolButtonIconOnly

    def set_iconic(self, on: bool) -> None:
        style = (Qt.ToolButtonStyle.ToolButtonIconOnly if on
                 else Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        if self.toolButtonStyle() != style:
            self.setToolButtonStyle(style)

    # -- the badge ---------------------------------------------------------------

    def badge(self) -> str:
        return self._badge

    def warning(self) -> bool:
        return self._warning

    def set_badge(self, text: str = "", warning: bool = False) -> None:
        text = str(text or "")
        if (text, warning) == (self._badge, self._warning):
            return
        self._badge, self._warning = text, warning
        badged = bool(text or warning)
        if bool(self.property("badged")) != badged:
            self.setProperty("badged", badged)
            _repolish(self)
        self.update()

    def paintEvent(self, ev) -> None:
        super().paintEvent(ev)
        if not (self._badge or self._warning):
            return
        text = "!" if self._warning else self._badge
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = QFont(self.font())
        font.setPixelSize(9)
        font.setBold(True)
        p.setFont(font)
        w = max(15.0, p.fontMetrics().horizontalAdvance(text) + 8.0)
        r = QRectF(self.width() - w - 4, (self.height() - 15) / 2, w, 15)
        p.setPen(Qt.PenStyle.NoPen)
        from ui import theme
        p.setBrush(QColor(theme.paint(AMBER if self._warning else ACCENT)))
        p.drawRoundedRect(r, 7.5, 7.5)
        p.setPen(QColor("#ffffff" if not self._warning else "#0d1117"))
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, text)
        p.end()

    # -- size ----------------------------------------------------------------------

    def width_for(self, iconic: bool) -> int:
        """The width this button asks for in the given style — the way
        QToolButton.sizeHint counts it, without switching the style."""
        self.ensurePolished()
        opt = QStyleOptionToolButton()
        self.initStyleOption(opt)
        opt.toolButtonStyle = (Qt.ToolButtonStyle.ToolButtonIconOnly if iconic
                               else Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        fm = self.fontMetrics()
        w, h = opt.iconSize.width(), opt.iconSize.height()
        if not iconic:
            ts = fm.size(Qt.TextFlag.TextShowMnemonic, self.text())
            w += 4 + ts.width() + fm.horizontalAdvance(" ") * 2
            h = max(h, ts.height())
        opt.rect.setSize(QSize(w, h))
        size = self.style().sizeFromContents(QStyle.ContentsType.CT_ToolButton, opt,
                                             QSize(w, h), self)
        return size.width()

    def event(self, ev) -> bool:
        # Only the icon on screen: the tooltip starts with the word.
        if ev.type() == QEvent.Type.ToolTip and self.iconic():
            tip = self.toolTip()
            word = self.text().replace("&", "")
            QToolTip.showText(ev.globalPos(), word + ("\n\n" + tip if tip else ""), self)
            return True
        return super().event(ev)


class PanelHeader(QWidget):
    """[mark] Wsparcie Claude ........ (tools) [end] — fitted to its width."""

    TITLE = "Wsparcie Claude"
    SHORT = "Claude"
    #: (title: full/short/none, tools as icons, end as icon) — widest first.
    STEPS = [("full", False, False), ("full", True, False), ("full", True, True),
             ("short", True, True), ("none", True, True)]

    def __init__(self, parent=None):
        super().__init__(parent)
        from ui.icons import icon_label
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        self._mark = icon_label("sparkle", ACCENT, 16)
        self._mark.setToolTip(self.TITLE)
        lay.addWidget(self._mark)
        self._title = QLabel(self.TITLE)
        self._title.setObjectName("claudeTitle")
        # The title never asks for width — the header decides its text.
        self._title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self._title.setMinimumWidth(0)
        lay.addWidget(self._title, 1)
        self._tools = QFrame()
        self._tools.setObjectName("claudeTools")
        self._tools_lay = QHBoxLayout(self._tools)
        self._tools_lay.setContentsMargins(2, 2, 2, 2)
        self._tools_lay.setSpacing(2)
        lay.addWidget(self._tools)
        self._end: HeadButton | None = None
        self._lay = lay
        self._step = 0
        self._fitting = False

    # -- content -------------------------------------------------------------------

    def add_tool(self, button: HeadButton) -> None:
        self._tools_lay.addWidget(button)

    def set_end(self, button: HeadButton) -> None:
        self._end = button
        self._lay.addWidget(button)

    def tools(self) -> list[HeadButton]:
        return [self._tools_lay.itemAt(i).widget() for i in range(self._tools_lay.count())]

    def step(self) -> int:
        return self._step

    def title_text(self) -> str:
        return self._title.text()

    # -- fitting ---------------------------------------------------------------------

    def _title_width(self, kind: str) -> int:
        if kind == "none":
            return 0
        self._title.ensurePolished()
        text = self.TITLE if kind == "full" else self.SHORT
        return self._title.fontMetrics().horizontalAdvance(text) + 4

    def needed(self, step: int) -> int:
        """The width the header needs at `step`."""
        title, tools_iconic, end_iconic = self.STEPS[step]
        spacing = self._lay.spacing()
        widths = [self._mark.width() or 16]
        tw = self._title_width(title)
        widths.append(tw)
        tools = [b for b in self.tools() if not b.isHidden()]
        if tools:
            m = self._tools_lay.contentsMargins()
            frame = self._tools.frameWidth() * 2 + m.left() + m.right()
            widths.append(frame + sum(b.width_for(tools_iconic) for b in tools)
                          + self._tools_lay.spacing() * (len(tools) - 1))
        if self._end is not None and not self._end.isHidden():
            widths.append(self._end.width_for(end_iconic))
        # The title's slot keeps its spacing even when empty.
        return sum(widths) + spacing * (len(widths) - 1)

    def fit(self) -> None:
        if self._fitting:
            return
        self._fitting = True
        try:
            width = self.width()
            step = len(self.STEPS) - 1
            for i in range(len(self.STEPS)):
                if self.needed(i) <= width:
                    step = i
                    break
            self._apply(step)
        finally:
            self._fitting = False

    def _apply(self, step: int) -> None:
        self._step = step
        title, tools_iconic, end_iconic = self.STEPS[step]
        text = {"full": self.TITLE, "short": self.SHORT, "none": ""}[title]
        if self._title.text() != text:
            self._title.setText(text)
        self._title.setToolTip("" if title == "full" else self.TITLE)
        for b in self.tools():
            b.set_iconic(tools_iconic)
        if self._end is not None:
            self._end.set_iconic(end_iconic)

    def resizeEvent(self, ev) -> None:
        super().resizeEvent(ev)
        self.fit()

    def showEvent(self, ev) -> None:
        super().showEvent(ev)
        self.fit()

    def event(self, ev) -> bool:
        result = super().event(ev)
        # A button changed its word or was shown/hidden: fit again.  Only
        # the chosen step is applied, so this settles at once.
        if ev.type() == QEvent.Type.LayoutRequest and self.isVisible():
            self.fit()
        return result

    def minimumSizeHint(self) -> QSize:
        # Never wider than the panel lets it be.
        return QSize(0, super().minimumSizeHint().height())

    def sizeHint(self) -> QSize:
        return QSize(self.needed(0), super().sizeHint().height())
