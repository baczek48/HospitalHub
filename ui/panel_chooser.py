"""Which conversation of the AMMS service panel a "Wsparcie Claude" thread
links with (2026-12-17; the look — owner: "okno podpinania do rozmów też
estetycznie dostosuj").

    [link]  Połącz z rozmową w panelu
            what linking gives
    ┌ Ten wątek ─────────────────────────────┐
    │ Kopie RMAN · Szpital … · 192.0.2.15     │
    └─────────────────────────────────────────┘
    [search………………………………………]
    (+) Nowa rozmowa w panelu
    TA PLACÓWKA
      Kopie RMAN Śrem          dziś 09:00
      Szpital … · RMAN …       [połączony]
    POZOSTAŁE ROZMOWY
      …
    Ustawienia panelu…        Anuluj  [Połącz]

The list comes from a thread (``api.chats``), never the UI thread; loading,
an empty result and an error have their own page.
"""

from __future__ import annotations

import threading
from datetime import date, datetime, timedelta

from PyQt6.QtCore import QEvent, QSize, Qt, QTimer
from PyQt6.QtGui import QPainter
from PyQt6.QtWidgets import (
    QDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QListWidget,
    QListWidgetItem, QPushButton, QSizePolicy, QStackedWidget, QVBoxLayout, QWidget,
)

import panel_link as pl

ACCENT = "#d97757"
ACCENT_HOVER = "#e88a6b"
NEW = "nowa"

_STYLE = f"""
QDialog {{ background: #0d1117; }}
QLabel {{ color: #c9d1d9; background: transparent; }}
QLabel#chTitle {{ color: #e6edf3; font-size: 15px; font-weight: bold; }}
QLabel#chLead {{ color: #8b949e; font-size: 12px; }}
QLabel#chMark {{ background: rgba(217, 119, 87, 0.16); border: 1px solid rgba(217, 119, 87, 0.45); border-radius: 10px; }}
QFrame#chThread {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; }}
QLabel#chCaption {{ color: #8b949e; font-size: 10px; font-weight: bold; }}
QLabel#chSection {{ color: #8b949e; font-size: 10px; font-weight: bold;
                    padding: 10px 4px 2px 6px; }}
QLabel#rowTitle {{ color: #e6edf3; font-size: 12px; font-weight: bold; }}
QLabel#rowNewTitle {{ color: {ACCENT_HOVER}; font-size: 12px; font-weight: bold; }}
QLabel#rowMeta, QLabel#rowWhen {{ color: #8b949e; font-size: 11px; }}
QLabel#rowIcon {{ background: #21262d; border-radius: 8px; }}
QLabel#rowNewIcon {{ background: rgba(217, 119, 87, 0.14); border: 1px dashed {ACCENT}; border-radius: 8px; }}
QLabel#pillAccent {{ color: {ACCENT_HOVER}; border: 1px solid rgba(217, 119, 87, 0.5); background: rgba(217, 119, 87, 0.12);
                     border-radius: 7px; padding: 1px 6px; font-size: 10px; }}
QLabel#pill {{ color: #8b949e; border: 1px solid #30363d; border-radius: 7px;
               padding: 1px 6px; font-size: 10px; }}
QLabel#chMsgTitle {{ color: #e6edf3; font-size: 13px; font-weight: bold; }}
QLabel#chMsgText {{ color: #8b949e; font-size: 12px; }}
QLabel#chFoot {{ color: #8b949e; font-size: 11px; }}
QLineEdit {{ background: #161b22; color: #e6edf3; border: 1px solid #30363d;
             border-radius: 8px; padding: 6px 8px; font-size: 12px; }}
QLineEdit:focus {{ border-color: {ACCENT}; }}
QListWidget {{ background: transparent; border: none; outline: none; }}
QListWidget::item {{ border: 1px solid transparent; border-radius: 8px; margin: 1px 0px; }}
QListWidget::item:hover {{ background: #161b22; border-color: #21262d; }}
QListWidget::item:selected {{ background: rgba(217, 119, 87, 0.13); border-color: {ACCENT}; }}
QPushButton {{ background: #21262d; color: #c9d1d9; border: 1px solid #30363d;
               border-radius: 7px; padding: 6px 14px; font-size: 12px; }}
QPushButton:hover {{ background: #30363d; border-color: {ACCENT}; }}
QPushButton:disabled {{ color: #484f58; border-color: #30363d; }}
QPushButton#chPrimary {{ background: {ACCENT}; color: #ffffff; border: none; font-weight: bold; }}
QPushButton#chPrimary:hover {{ background: {ACCENT_HOVER}; }}
QPushButton#chPrimary:disabled {{ background: #5c3322; color: #a8806f; }}
QPushButton#chLink {{ background: transparent; border: none; color: #8b949e; padding: 6px 4px; }}
QPushButton#chLink:hover {{ color: {ACCENT_HOVER}; }}
"""


def when(text: str, today: date | None = None) -> str:
    """"2026-12-17 09:00:00" → "dziś 09:00" / "wczoraj 14:20" / "16.12 14:20"
    / "16.12.2025"."""
    try:
        dt = datetime.fromisoformat(str(text).strip().replace("T", " ")[:19])
    except ValueError:
        return str(text or "")[:16]
    today = today or date.today()
    if dt.date() == today:
        return f"dziś {dt:%H:%M}"
    if dt.date() == today - timedelta(days=1):
        return f"wczoraj {dt:%H:%M}"
    if dt.year == today.year:
        return f"{dt:%d.%m %H:%M}"
    return f"{dt:%d.%m.%Y}"


def threads_word(n: int) -> str:
    if n == 1:
        return "1 wątek HH"
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return f"{n} wątki HH"
    return f"{n} wątków HH"


def chats_word(n: int) -> str:
    if n == 1:
        return "1 rozmowa"
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return f"{n} rozmowy"
    return f"{n} rozmów"


class _Elided(QLabel):
    """One line, "…" at the end when it does not fit — never wider than
    the row gives it; the whole text in the tooltip."""

    def __init__(self, text: str, name: str):
        super().__init__(text)
        self.setObjectName(name)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setMinimumWidth(0)
        self.setToolTip(text)

    def paintEvent(self, ev) -> None:
        p = QPainter(self)
        p.setFont(self.font())
        p.setPen(self.palette().color(self.foregroundRole()))
        text = self.fontMetrics().elidedText(self.text(), Qt.TextElideMode.ElideRight,
                                             self.contentsRect().width())
        p.drawText(self.contentsRect(), int(Qt.AlignmentFlag.AlignLeft
                                            | Qt.AlignmentFlag.AlignVCenter), text)
        p.end()


def _icon_box(name: str, color: str, box: str) -> QLabel:
    from ui.icons import pixmap
    lbl = QLabel()
    lbl.setObjectName(box)
    lbl.setFixedSize(30, 30)
    lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    lbl.setPixmap(pixmap(name, color, 15, lbl))
    return lbl


def _pill(text: str, accent: bool = False) -> QLabel:
    lbl = QLabel(text)
    lbl.setObjectName("pillAccent" if accent else "pill")
    return lbl


class _Row(QWidget):
    """One conversation (or "Nowa rozmowa") in the list."""

    def __init__(self, title: str, meta: str, *, new: bool = False, right: str = "",
                 pills: list[QLabel] | None = None):
        super().__init__()
        grid = QGridLayout(self)
        grid.setContentsMargins(8, 6, 10, 6)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(1)
        grid.addWidget(_icon_box("plus" if new else "chat",
                                 ACCENT_HOVER if new else "#8b949e",
                                 "rowNewIcon" if new else "rowIcon"), 0, 0, 2, 1,
                       Qt.AlignmentFlag.AlignVCenter)
        grid.addWidget(_Elided(title, "rowNewTitle" if new else "rowTitle"), 0, 1)
        grid.addWidget(_Elided(meta, "rowMeta"), 1, 1)
        grid.setColumnStretch(1, 1)
        if right:
            lbl = QLabel(right)
            lbl.setObjectName("rowWhen")
            grid.addWidget(lbl, 0, 2, Qt.AlignmentFlag.AlignRight)
        if pills:
            box = QHBoxLayout()
            box.setSpacing(4)
            box.addStretch()
            for p in pills:
                box.addWidget(p)
            grid.addLayout(box, 1, 2, Qt.AlignmentFlag.AlignRight)


class PanelChooser(QDialog):
    """Which panel conversation to link with (or a new one).  After
    ``exec()``: ``chosen`` — a chat id, "nowa" or None."""

    def __init__(self, parent, hospital: str, api, style: str = "", *,
                 thread_id: str | None = None, thread_title: str = "",
                 machine: str = "", current: str | None = None):
        super().__init__(parent)
        self._api, self._hospital = api, hospital
        self._thread_id, self._current = thread_id, current
        self.chosen: str | None = None
        self._found: list[dict] = []
        self._loaded = False
        self.setWindowTitle("Połącz z rozmową w panelu serwisowym AMMS")
        self.resize(540, 600)
        self.setMinimumSize(380, 420)
        self.setStyleSheet(_STYLE)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 14)
        lay.setSpacing(10)

        # The head: what this is and what it gives.
        from ui.icons import pixmap
        head = QHBoxLayout()
        head.setSpacing(12)
        mark = QLabel()
        mark.setObjectName("chMark")
        mark.setFixedSize(40, 40)
        mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        mark.setPixmap(pixmap("link", ACCENT_HOVER, 20, mark))
        head.addWidget(mark, 0, Qt.AlignmentFlag.AlignTop)
        words = QVBoxLayout()
        words.setSpacing(2)
        title = QLabel("Połącz z rozmową w panelu")
        title.setObjectName("chTitle")
        words.addWidget(title)
        lead = QLabel("Claude w panelu zobaczy ten wątek, a Claude tutaj — ustalenia "
                      "rozmowy i wspólną kartę sprawy.")
        lead.setObjectName("chLead")
        lead.setWordWrap(True)
        words.addWidget(lead)
        head.addLayout(words, 1)
        lay.addLayout(head)

        # This thread — what is being linked.
        card = QFrame()
        card.setObjectName("chThread")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(12, 8, 12, 9)
        cl.setSpacing(2)
        cap = QLabel("TEN WĄTEK")
        cap.setObjectName("chCaption")
        cl.addWidget(cap)
        cl.addWidget(_Elided(thread_title or "Rozmowa z Claude'em", "rowTitle"))
        meta = " · ".join(x for x in (hospital, machine) if x)
        if meta:
            cl.addWidget(_Elided(meta, "rowMeta"))
        lay.addWidget(card)

        self._search = QLineEdit()
        self._search.setPlaceholderText("Szukaj po tytule, sprawie albo placówce…")
        self._search.setClearButtonEnabled(True)
        from ui.icons import icon
        self._search.addAction(icon("search", "#8b949e"), QLineEdit.ActionPosition.LeadingPosition)
        self._search.installEventFilter(self)
        lay.addWidget(self._search)

        # The list, or a message (loading, error).
        self._pages = QStackedWidget()
        self._list = QListWidget()
        self._list.setVerticalScrollMode(QListWidget.ScrollMode.ScrollPerPixel)
        self._list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._list.setResizeMode(QListWidget.ResizeMode.Adjust)
        self._list.itemDoubleClicked.connect(lambda _i: self._accept())
        self._list.currentItemChanged.connect(lambda *_: self._sync_ok())
        self._pages.addWidget(self._list)
        self._msg = QWidget()
        ml = QVBoxLayout(self._msg)
        ml.addStretch()
        self._msg_icon = QLabel()
        self._msg_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ml.addWidget(self._msg_icon)
        self._msg_title = QLabel()
        self._msg_title.setObjectName("chMsgTitle")
        self._msg_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ml.addWidget(self._msg_title)
        self._msg_text = QLabel()
        self._msg_text.setObjectName("chMsgText")
        self._msg_text.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._msg_text.setWordWrap(True)
        ml.addWidget(self._msg_text)
        row = QHBoxLayout()
        row.addStretch()
        self._btn_retry = QPushButton("Spróbuj ponownie")
        self._btn_retry.clicked.connect(self._load)
        row.addWidget(self._btn_retry)
        self._btn_new_anyway = QPushButton("Utwórz nową rozmowę")
        self._btn_new_anyway.clicked.connect(lambda: self._finish(NEW))
        row.addWidget(self._btn_new_anyway)
        row.addStretch()
        ml.addLayout(row)
        ml.addStretch()
        self._pages.addWidget(self._msg)
        lay.addWidget(self._pages, 1)

        foot = QHBoxLayout()
        self._btn_settings = QPushButton("Ustawienia panelu…")
        self._btn_settings.setObjectName("chLink")
        self._btn_settings.setIcon(icon("gear", "#8b949e", ACCENT_HOVER))
        self._btn_settings.clicked.connect(self._settings)
        foot.addWidget(self._btn_settings)
        self._count = QLabel("")
        self._count.setObjectName("chFoot")
        foot.addWidget(self._count)
        foot.addStretch()
        cancel = QPushButton("Anuluj")
        cancel.clicked.connect(self.reject)
        foot.addWidget(cancel)
        self._ok = QPushButton("Połącz")
        self._ok.setObjectName("chPrimary")
        self._ok.setDefault(True)
        self._ok.clicked.connect(self._accept)
        foot.addWidget(self._ok)
        lay.addLayout(foot)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(350)
        self._timer.timeout.connect(self._load)
        self._search.textChanged.connect(lambda _t: self._timer.start())
        self._search.returnPressed.connect(self._enter)
        self._box: dict | None = None
        self._poll = QTimer(self)
        self._poll.setInterval(40)
        self._poll.timeout.connect(self._check)
        self._load()

    # -- loading ---------------------------------------------------------------------

    def _message(self, icon_name: str, color: str, title: str, text: str,
                 retry: bool = False) -> None:
        from ui.icons import pixmap
        self._msg_icon.setPixmap(pixmap(icon_name, color, 30, self._msg_icon))
        self._msg_title.setText(title)
        self._msg_text.setText(text)
        self._btn_retry.setVisible(retry)
        self._btn_new_anyway.setVisible(False)
        self._pages.setCurrentWidget(self._msg)
        self._sync_ok()

    def _load(self) -> None:
        self._timer.stop()
        if not self._loaded:
            self._message("refresh", "#8b949e", "Pobieram rozmowy z panelu…",
                          "Zwykle trwa to chwilę.")
        else:
            self._count.setText("Szukam…")
        box: dict = {}
        self._box = box
        hospital, search = self._hospital, self._search.text().strip()

        def work():
            try:
                box["ok"] = self._api.chats(hospital, search)
            except pl.PanelError as exc:
                box["err"] = str(exc)
            except Exception as exc:              # never kill the dialog
                box["err"] = f"Błąd połączenia z panelem ({type(exc).__name__})."
        threading.Thread(target=work, name="panel-chats", daemon=True).start()
        self._poll.start()

    def _check(self) -> None:
        box = self._box
        if not box:
            return
        self._poll.stop()
        if "err" in box:
            self._loaded = False
            self._count.setText("")
            self._message("help", "#f85149", "Nie udało się pobrać rozmów z panelu",
                          box["err"], retry=True)
            return
        self._loaded = True
        self._fill(box["ok"])

    # -- the list ------------------------------------------------------------------------

    def _add(self, widget: QWidget, data=None, selectable: bool = True) -> QListWidgetItem:
        item = QListWidgetItem()
        if data is not None:
            item.setData(Qt.ItemDataRole.UserRole, data)
        if not selectable:
            item.setFlags(Qt.ItemFlag.NoItemFlags)
        self._list.addItem(item)
        self._list.setItemWidget(item, widget)
        # Measured in the list — with the dialog's style sheet (paddings).
        widget.ensurePolished()
        for child in widget.findChildren(QWidget):
            child.ensurePolished()
        item.setSizeHint(QSize(0, widget.sizeHint().height()))
        return item

    def _section(self, text: str) -> None:
        lbl = QLabel(text.upper())
        lbl.setObjectName("chSection")
        self._add(lbl, selectable=False)

    def _fill(self, found: list[dict]) -> None:
        keep = self._list.currentItem().data(Qt.ItemDataRole.UserRole) \
            if self._list.currentItem() is not None else None
        self._found = found
        # The list on screen before it is filled: the rows take its width
        # (filled while hidden, they kept a default 640 px — the dates and
        # the labels fell off the right edge).
        self._pages.setCurrentWidget(self._list)
        self._list.clear()
        new = self._add(_Row("Nowa rozmowa w panelu",
                             "Panel założy rozmowę z treści tego wątku", new=True), NEW)
        here = [c for c in found if c.get("ta_placowka")]
        rest = [c for c in found if not c.get("ta_placowka")]
        pick = None
        for title, group in (("Ta placówka" + (f" — {self._hospital}" if self._hospital else ""),
                              here), ("Pozostałe rozmowy" if here else "Rozmowy w panelu", rest)):
            if not group:
                continue
            self._section(title)
            for c in group:
                item = self._add(self._chat_row(c), c["id"])
                if c["id"] == keep or (keep is None and c["id"] == self._current):
                    pick = item
        if not found:
            query = self._search.text().strip()
            note = QLabel(f"Brak rozmów pasujących do „{query}”." if query
                          else "W panelu nie ma jeszcze rozmów — utwórz nową.")
            note.setObjectName("chSection")
            note.setWordWrap(True)
            self._add(note, selectable=False)
        if pick is None and keep == NEW:
            pick = new
        if pick is None:
            first_here = next((i for i in range(self._list.count())
                               if self._list.item(i).data(Qt.ItemDataRole.UserRole)
                               in {c["id"] for c in here}), None)
            pick = self._list.item(first_here) if first_here is not None else new
        self._list.setCurrentItem(pick)
        self._list.doItemsLayout()
        self._list.scrollToItem(pick)
        n_here = len(here)
        self._count.setText(chats_word(len(found))
                            + (f" · {n_here} z tej placówki" if n_here else ""))
        self._sync_ok()

    def _chat_row(self, c: dict) -> _Row:
        meta = " · ".join(str(x) for x in (c.get("placowka"), c.get("sprawa")) if x) \
            or "rozmowa bez sprawy"
        others = [w for w in c.get("watki") or [] if w != self._thread_id]
        pills = []
        if c["id"] == self._current or (self._thread_id and self._thread_id in (c.get("watki") or [])):
            pills.append(_pill("połączony", accent=True))
        if others:
            pills.append(_pill(threads_word(len(others))))
        return _Row(c.get("tytul") or "(bez tytułu)", meta, right=when(c.get("zmieniono", "")),
                    pills=pills)

    # -- choosing ---------------------------------------------------------------------

    def _selected(self):
        item = self._list.currentItem()
        if item is None or self._pages.currentWidget() is not self._list:
            return None
        return item.data(Qt.ItemDataRole.UserRole)

    def _sync_ok(self) -> None:
        chosen = self._selected()
        if chosen == NEW:
            self._ok.setText("Utwórz i połącz")
        elif chosen is not None and chosen == self._current:
            self._ok.setText("Już połączony")
        else:
            self._ok.setText("Połącz")
        self._ok.setEnabled(chosen is not None and chosen != self._current)

    def _accept(self) -> None:
        chosen = self._selected()
        if chosen is None or chosen == self._current:
            return
        self._finish(chosen)

    def _finish(self, chosen: str) -> None:
        self.chosen = chosen
        self.accept()

    def _enter(self) -> None:
        if self._timer.isActive():
            self._load()                    # typed and pressed Enter: search now
        else:
            self._accept()

    def eventFilter(self, obj, ev) -> bool:
        # ↓ from the search box goes into the list.
        if obj is self._search and ev.type() == QEvent.Type.KeyPress \
                and ev.key() == Qt.Key.Key_Down and self._pages.currentWidget() is self._list:
            self._list.setFocus()
            return True
        return super().eventFilter(obj, ev)

    def _settings(self) -> None:
        from ui.obserwatorium_dialog import PanelSettingsDialog
        if PanelSettingsDialog(self).exec() == QDialog.DialogCode.Accepted:
            self._loaded = False
            self._load()
