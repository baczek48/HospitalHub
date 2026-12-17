"""Who may collect the database state (2026-12-17, owner): "żeby nie wszyscy
mieli do tego dostęp" — the vault travels to everyone, so a machine marked
"Stan bazy" would show its button to every user.

Collecting is unlocked once per computer and Windows account with the admin
password of the open vault (the one of "Admin"); until then every "Stan bazy"
entry is hidden — the buttons, the menu entries, the machine option — and
"Ustawienia → Odblokuj zbieranie stanu baz…" is the one way in. "Zablokuj"
takes it back without a password.

The mark in config.json is tied to this computer and account: copied to
another computer it unlocks nothing. It keeps honest users out of a feature,
it is not a lock against someone who edits the program's files — the
database itself is still reached only with the machine's SSH credentials.
"""

from __future__ import annotations

import hashlib
import hmac
import os

from PyQt6.QtCore import QObject, pyqtSignal
from PyQt6.QtWidgets import QMessageBox

from config import load_db_state_unlock, save_db_state_unlock

_KEY = b"HospitalHub/stan-bazy/1"


def _who() -> str:
    return "%s\\%s" % (os.environ.get("COMPUTERNAME", ""), os.environ.get("USERNAME", ""))


def _mark() -> str:
    return hmac.new(_KEY, _who().lower().encode("utf-8"), hashlib.sha256).hexdigest()


def unlocked() -> bool:
    return hmac.compare_digest(load_db_state_unlock(), _mark())


class _Notifier(QObject):
    changed = pyqtSignal(bool)


_notifier: _Notifier | None = None


def notifier() -> _Notifier:
    """Every window that shows a "Stan bazy" entry listens here."""
    global _notifier
    from PyQt6 import sip
    if _notifier is None or sip.isdeleted(_notifier):
        _notifier = _Notifier()
    return _notifier


def set_unlocked(on: bool) -> None:
    save_db_state_unlock(_mark() if on else "")
    notifier().changed.emit(on)


def ask_unlock(parent, admin_hash: str, admin_salt: str) -> bool:
    """The admin password of the open vault → unlocked on this computer.
    True when it is unlocked afterwards."""
    if unlocked():
        return True
    if not admin_hash:
        QMessageBox.information(
            parent, "Zbieranie stanu baz",
            "Ten vault nie ma hasła admina, więc nie ma czym odblokować zbierania stanu baz.\n"
            "Ustaw je w menu: Plik → Ustaw / zmień hasło admina.")
        return False
    from crypto import verify_admin_password
    from ui.dialogs import AdminUnlockDialog
    dlg = AdminUnlockDialog(parent, verify=lambda pw: verify_admin_password(
        pw, admin_hash, admin_salt))
    dlg.setWindowTitle("Odblokuj zbieranie stanu baz")
    if not dlg.exec():
        return False
    if not verify_admin_password(dlg.get_password() or "", admin_hash, admin_salt):
        return False
    set_unlocked(True)
    QMessageBox.information(
        parent, "Zbieranie stanu baz",
        "Zbieranie stanu baz jest odblokowane na tym komputerze (konto %s).\n"
        "Przyciski „Stan bazy” pojawią się przy oznaczonych maszynach.\n"
        "Zablokujesz je w menu Ustawienia." % (os.environ.get("USERNAME", "") or "Windows"))
    return True


def add_menu_action(menu, parent, admin_keys):
    """"Odblokuj… / Zablokuj zbieranie stanu baz" in a settings menu.
    ``admin_keys()`` → (admin_hash, admin_salt) of the window's vault."""
    act = menu.addAction("")

    def show(_on=None):
        try:
            act.setText("Zablokuj zbieranie stanu baz" if unlocked()
                        else "Odblokuj zbieranie stanu baz…")
            act.setToolTip("Przyciski „Stan bazy” (kopie RMAN, archivelogi, FRA…) — "
                           "na tym komputerze odblokowuje je jednorazowo hasło admina.")
        except RuntimeError:            # the menu is gone with its window
            pass

    def run():
        if unlocked():
            set_unlocked(False)
        else:
            ask_unlock(parent, *admin_keys())

    act.triggered.connect(run)
    menu.aboutToShow.connect(show)
    show()
    return act
