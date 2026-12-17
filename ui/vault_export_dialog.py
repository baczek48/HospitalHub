"""Plik → „Eksportuj vault…” (2026-12-17, owner): a copy of the main vault
with machines, logins, passwords… ticked off.

"chodzi mi o vault main a nie szpitala" — the one-hospital export stays as
it was; this one is the whole vault.  The tree: hospital → machines and
databases → logins, plus each hospital's AMMS account and notes.  The
"Hasło" column unticked = the login goes without its password.  Admin items
are on the list only with the admin mode unlocked; locked, they go as they
are (the copy keeps the vault's admin password).  The choice is remembered
per vault file (config.export_choice, ids only)."""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox, QDialog, QFormLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QMessageBox, QPushButton, QTreeWidget, QTreeWidgetItem, QTreeWidgetItemIterator,
    QVBoxLayout, QWidget,
)

import vault_export
from ui.style import FormStyled

__all__ = ["ExportVaultDialog"]

_ID = Qt.ItemDataRole.UserRole
_NOPASS = "brak"


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class ExportVaultDialog(FormStyled, QDialog):
    def __init__(self, parent=None, hospitals=(), admin_unlocked: bool = False,
                 choice: dict | None = None, admin_items: int = 0):
        super().__init__(parent)
        self._hospitals = list(hospitals)
        self._admin_unlocked = admin_unlocked
        choice = choice or {}
        self._skip0 = set(choice.get("skip") or [])
        self._nopass0 = set(choice.get("no_password") or [])
        self._shown: set = set()
        self._updating = False
        self._result = None
        self.setWindowTitle("Eksportuj vault")
        self.setMinimumSize(640, 620)
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(8)
        info = QLabel("Kopia tego vaulta do osobnego pliku — <b>bez tego, co "
                      "odznaczysz</b>. Otwarty vault i jego plik się nie zmieniają.<br>"
                      "Kolumna „Hasło”: odznaczone = login trafi do pliku bez hasła.")
        info.setWordWrap(True)
        lay.addWidget(info)

        tools = QHBoxLayout()
        self._filter = QLineEdit()
        self._filter.setPlaceholderText("Szukaj szpitala, maszyny, loginu…")
        self._filter.textChanged.connect(self._apply_filter)
        tools.addWidget(self._filter, 1)
        for text, slot in (("Rozwiń", lambda: self._tree.expandAll()),
                           ("Zwiń", lambda: self._tree.collapseAll()),
                           ("Zaznacz wszystko", lambda: self._tick_all(True)),
                           ("Odznacz wszystko", lambda: self._tick_all(False))):
            b = QPushButton(text)
            b.clicked.connect(slot)
            tools.addWidget(b)
        lay.addLayout(tools)

        self._tree = self._build_tree()
        lay.addWidget(self._tree, 1)
        self._counts = QLabel("")
        self._counts.setWordWrap(True)
        self._counts.setStyleSheet("color: #8b949e;")
        lay.addWidget(self._counts)
        if admin_items and not admin_unlocked:
            note = QLabel(f"Pozycje admina ({admin_items}) nie są na liście (tryb admina "
                          "zablokowany) — trafią do pliku tak jak są, chronione hasłem "
                          "admina tego vaulta.")
            note.setWordWrap(True)
            note.setStyleSheet("color: #8b949e;")
            lay.addWidget(note)

        self._own_pass = QCheckBox("Inne hasło pliku niż hasło główne tego vaulta")
        lay.addWidget(self._own_pass)
        self._pass_box = QWidget()
        form = QFormLayout(self._pass_box)
        form.setContentsMargins(0, 0, 0, 0)
        self._pass = QLineEdit()
        self._pass.setEchoMode(QLineEdit.EchoMode.Password)
        self._pass.setPlaceholderText("Minimum 8 znaków")
        form.addRow("Hasło pliku:", self._pass)
        self._pass2 = QLineEdit()
        self._pass2.setEchoMode(QLineEdit.EchoMode.Password)
        self._pass2.setPlaceholderText("Powtórz hasło")
        form.addRow("Potwierdź:", self._pass2)
        self._pass_box.setVisible(False)
        self._own_pass.toggled.connect(self._pass_box.setVisible)
        lay.addWidget(self._pass_box)

        row = QHBoxLayout()
        cancel = QPushButton("Anuluj")
        cancel.clicked.connect(self.reject)
        row.addWidget(cancel)
        ok = QPushButton("Eksportuj…")
        ok.setDefault(True)
        ok.clicked.connect(self._accept)
        row.addWidget(ok)
        lay.addLayout(row)
        self._refresh()

    # -- the tree ------------------------------------------------------- #

    def _build_tree(self) -> QTreeWidget:
        tree = QTreeWidget()
        tree.setColumnCount(2)
        tree.setHeaderLabels(["Element", "Hasło"])
        tree.setUniformRowHeights(True)
        header = tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setStretchLastSection(False)
        flags = Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled

        def add(parent, text, item_id, password=None):
            item = QTreeWidgetItem([text, ""])
            item.setFlags(item.flags() | flags)
            item.setData(0, _ID, item_id)
            item.setCheckState(0, Qt.CheckState.Unchecked if item_id in self._skip0
                               else Qt.CheckState.Checked)
            if password is not None:
                if password:
                    item.setCheckState(1, Qt.CheckState.Unchecked
                                       if item_id in self._nopass0 else Qt.CheckState.Checked)
                else:
                    item.setText(1, _NOPASS)
            if parent is None:
                tree.addTopLevelItem(item)
            else:
                parent.addChild(item)
            self._shown.add(item_id)
            return item

        def visible(x) -> bool:
            return self._admin_unlocked or not x.admin_only

        def admin(x) -> str:
            return "  · admin" if x.admin_only else ""

        for h in self._hospitals:
            top = add(None, h.name or "(szpital)", h.id)
            font = top.font(0)
            font.setBold(True)
            top.setFont(0, font)
            for m in h.machines:
                if not visible(m):
                    continue
                name = m.name or m.ip or "(maszyna)"
                ip = f"  ({m.ip})" if m.name and m.ip else ""
                row = add(top, f"{name}{ip}  · {m.connection_type}{admin(m)}", m.id)
                self._logins(row, m.credentials, add, visible, admin)
            for d in h.databases:
                if not visible(d):
                    continue
                name = d.name or d.host or "(baza)"
                where = f"  ({d.host}:{d.port})" if d.host else ""
                row = add(top, f"{name}{where}  · {d.db_type}{admin(d)}", d.id)
                self._logins(row, d.credentials, add, visible, admin)
            if h.amms_url or h.amms_login or h.amms_password:
                add(top, "Konto AMMS" + (f" — {h.amms_login}" if h.amms_login else ""),
                    vault_export.amms_id(h), h.amms_password)
            if h.notes.strip():
                add(top, "Notatki szpitala", vault_export.notes_id(h))
        tree.itemChanged.connect(self._on_changed)
        return tree

    @staticmethod
    def _logins(row, credentials, add, visible, admin):
        for c in credentials:
            if not visible(c):
                continue
            text = c.login or "(bez loginu)"
            if c.note:
                text += f" — {c.note.splitlines()[0][:60]}"
            add(row, text + admin(c), c.id, c.password)

    def _items(self):
        it = QTreeWidgetItemIterator(self._tree)
        while it.value() is not None:
            yield it.value()
            it += 1

    def _on_changed(self, _item, _column):
        if not self._updating:
            self._refresh()

    def _tick_all(self, on: bool):
        self._updating = True
        state = Qt.CheckState.Checked if on else Qt.CheckState.Unchecked
        for i in range(self._tree.topLevelItemCount()):
            self._tree.topLevelItem(i).setCheckState(0, state)
        self._updating = False
        self._refresh()

    def _refresh(self):
        """Whatever is under an unticked row is greyed out (it goes out with it)."""
        self._updating = True

        def walk(item, off: bool):
            for i in range(item.childCount()):
                child = item.child(i)
                child.setDisabled(off)
                walk(child, off or child.checkState(0) != Qt.CheckState.Checked)

        for i in range(self._tree.topLevelItemCount()):
            top = self._tree.topLevelItem(i)
            walk(top, top.checkState(0) != Qt.CheckState.Checked)
        self._updating = False
        skip, nopass = self.choice()
        summary = vault_export.vault_selection_summary(self._hospitals, skip, nopass)
        self._counts.setText(("Twój wybór: " + ", ".join(summary) + ".") if summary
                             else "Eksportowane jest wszystko.")

    def _apply_filter(self, text: str):
        words = text.lower().split()
        for i in range(self._tree.topLevelItemCount()):
            top = self._tree.topLevelItem(i)
            texts = [top.text(0).lower()]
            stack = [top]
            while stack:
                node = stack.pop()
                for j in range(node.childCount()):
                    texts.append(node.child(j).text(0).lower())
                    stack.append(node.child(j))
            blob = " ".join(texts)
            top.setHidden(bool(words) and not all(w in blob for w in words))
            if words and not top.isHidden():
                top.setExpanded(True)

    def choice(self) -> tuple[set, set]:
        """(skip, no_password): the ids unticked now, and those remembered for
        items not on the list (admin items while the admin is locked)."""
        skip = {x for x in self._skip0 if x not in self._shown}
        nopass = {x for x in self._nopass0 if x not in self._shown}
        for item in self._items():
            item_id = item.data(0, _ID)
            if item.checkState(0) != Qt.CheckState.Checked:
                skip.add(item_id)
            if (item.data(1, Qt.ItemDataRole.CheckStateRole) is not None
                    and item.checkState(1) != Qt.CheckState.Checked):
                nopass.add(item_id)
        return skip, nopass

    def _accept(self):
        password = ""
        if self._own_pass.isChecked():
            password = self._pass.text()
            if len(password) < 8:
                QMessageBox.warning(self, "Błąd", "Hasło pliku musi mieć minimum 8 znaków.")
                return
            if password != self._pass2.text():
                QMessageBox.warning(self, "Błąd", "Hasła pliku nie są identyczne.")
                return
        skip, nopass = self.choice()
        if all(h.id in skip for h in self._hospitals):
            QMessageBox.warning(self, "Eksport", "Odznaczone są wszystkie szpitale — "
                                "nie ma czego eksportować.")
            return
        self._result = (password, skip, nopass)
        self.accept()

    def get_result(self):
        """(file password or "" = the vault's master password, skip, no_password)."""
        return self._result
