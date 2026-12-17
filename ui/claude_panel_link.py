"""The "Panel" button of "Wsparcie Claude": a thread linked with a
conversation of the AMMS service panel (2026-12-17, owner).

A mixin of :class:`ui.claude_panel.ClaudeSupportPanel` — the HTTP side is
:mod:`panel_link`.  What it does:

* "Panel" → not linked: a list of the panel's conversations (this hospital's
  first), a search, "Nowa rozmowa w panelu"; linked: "Otwórz w panelu",
  "Rozłącz".  Linking saves the thread (a linked thread never expires);
* before a turn of a linked thread: the panel's context (card, new messages)
  goes in front of the owner's message — as data, in its own block; the
  panel being away does not stop the turn (3 s, then without it);
* after a turn: the new messages go to the panel; what failed for lack of a
  connection goes with the next one;
* every minute: are there new messages in the panel? → "Panel (3)".

Network calls run in a thread; their results come back through the panel's
``_panel_result`` signal.
"""

from __future__ import annotations

import threading
from datetime import datetime

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtWidgets import QDialog, QMenu

import panel_link as pl
from ui.panel_chooser import PanelChooser  # noqa: F401  (tests, the menu)


def _messages(n: int) -> str:
    return "1 wiadomość" if n == 1 else f"{n} wiadomości"

_POLL_MS = 60_000


class PanelLinkMixin:
    """State and behaviour of the link; the panel calls the hooks."""

    # -- set-up ---------------------------------------------------------------

    def _init_panel_link(self, thread, hospital: str, api) -> None:
        self._panel_api = api or pl
        self._hospital = (hospital or "").strip()
        self._panel = dict((thread or {}).get("panel") or {})
        # A resumed thread's Claude remembers the context it had: only what
        # is new.  A new conversation gets everything.
        self._panel_fresh = not (thread is not None and self._panel.get("chat")
                                 and self._panel.get("last_id") is not None)
        self._panel_error = ""
        self._panel_new = 0
        self._panel_turn = None          # the context of the running turn
        self._panel_pushing = False
        self._panel_poll = QTimer(self)
        self._panel_poll.setInterval(_POLL_MS)
        self._panel_poll.timeout.connect(self._panel_check_new)
        self._panel_result.connect(self._on_panel_result,
                                   Qt.ConnectionType.QueuedConnection)

    def _build_panel_button(self, head) -> None:
        from ui.claude_header import HeadButton
        self._btn_panel = HeadButton("Panel", "link")
        self._btn_panel.clicked.connect(self._panel_menu)
        self._btn_panel.setVisible(self._store is not None)
        head.add_tool(self._btn_panel)
        self._panel_show()

    def _panel_linked(self) -> bool:
        return bool(self._panel.get("chat"))

    def _panel_show(self) -> None:
        btn = getattr(self, "_btn_panel", None)
        if btn is None:
            return
        from ui.claude_header import ACCENT_HOVER
        linked = self._panel_linked()
        # The word stays "Panel": linked — the accent; news — a number on the
        # corner; a problem — "!" (the tooltip and the menu say which).
        btn.set_icon("link", ACCENT_HOVER if linked else "#c9d1d9")
        btn.set_accent(linked)
        btn.set_badge(str(self._panel_new) if linked and self._panel_new else "",
                      warning=bool(self._panel_error))
        if linked:
            tip = f"Połączony z rozmową panelu: {self._panel.get('title', '')}"
            if self._panel_new:
                tip += f"\nNowe wiadomości w panelu: {self._panel_new} — Claude dostanie je " \
                       "przy następnym pytaniu."
        else:
            tip = ("Połącz ten wątek z rozmową w panelu serwisowym AMMS — Claude po obu "
                   "stronach zobaczy ustalenia i wspólną kartę sprawy")
        if self._panel_error:
            tip += "\n\nProblem: " + self._panel_error
        btn.setToolTip(tip)
        btn.setAccessibleName("Panel" + (" — połączony" if linked else "")
                              + (f", nowe: {self._panel_new}" if linked and self._panel_new else "")
                              + (" — problem z połączeniem" if self._panel_error else ""))
        if self._panel_linked() and not self._ended:
            if not self._panel_poll.isActive():
                self._panel_poll.start()
        else:
            self._panel_poll.stop()

    # -- the menu and the link -------------------------------------------------

    def _panel_menu(self) -> None:
        """Not linked: straight to the choice.  Linked: what to do with it."""
        if not self._panel_linked():
            self._panel_choose()
            return
        from ui.icons import icon
        menu = QMenu(self)
        head = menu.addAction(icon("link", "#e88a6b", disabled="#e88a6b"),
                              f"Połączony z: {self._panel.get('title', '')}")
        head.setEnabled(False)
        if self._panel_error:
            err = menu.addAction(icon("help", "#d29922", disabled="#d29922"),
                                 self._panel_error[:120])
            err.setEnabled(False)
        menu.addSeparator()
        url = pl.full_url(self._panel.get("url") or "") if self._panel.get("url") else None
        act_open = menu.addAction(icon("external", "#c9d1d9"), "Otwórz w panelu")
        act_open.setEnabled(bool(url))
        act_change = menu.addAction(icon("connect", "#c9d1d9"), "Połącz z inną rozmową…")
        act_unlink = menu.addAction(icon("unlink", "#c9d1d9"), "Rozłącz")
        menu.addSeparator()
        act_settings = menu.addAction(icon("gear", "#c9d1d9"), "Ustawienia panelu (adres, klucz)…")
        chosen = menu.exec(self._btn_panel.mapToGlobal(self._btn_panel.rect().bottomLeft()))
        if chosen is None:
            return
        if chosen is act_settings:
            from ui.obserwatorium_dialog import PanelSettingsDialog
            PanelSettingsDialog(self).exec()
        elif chosen is act_open and url:
            from PyQt6.QtCore import QUrl
            from PyQt6.QtGui import QDesktopServices
            QDesktopServices.openUrl(QUrl(url))
        elif chosen is act_unlink:
            self._panel_push(link="")
        elif chosen is act_change:
            self._panel_choose()

    def _panel_choose(self) -> None:
        if not pl.configured():
            from ui.obserwatorium_dialog import PanelSettingsDialog
            if PanelSettingsDialog(self).exec() != QDialog.DialogCode.Accepted \
                    or not pl.configured():
                return
        if not self._saved and (self._store is None or not self._store.unlocked):
            self._save_thread()             # says why it cannot
            return
        dlg = PanelChooser(self, self._hospital, self._panel_api,
                           thread_id=self._session_id,
                           thread_title=self._title or "Rozmowa z Claude'em",
                           machine=self._target.label(),
                           current=self._panel.get("chat"))
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.chosen:
            self.link_panel(dlg.chosen)

    def link_panel(self, chat: str) -> None:
        """Link with panel conversation `chat` ("nowa": a new one).  A linked
        thread is a saved one: the panel points at it."""
        if not self._saved:
            self._save_thread()
            if not self._saved:
                return
        self._panel_push(link=chat)

    # -- talking to the panel ----------------------------------------------------

    def _thread_meta(self) -> dict:
        now = datetime.now().astimezone().isoformat(timespec="seconds")
        thread = self._store.get(self._session_id) if self._store is not None else None
        return {"id": self._session_id, "title": self._title or "Wątek HospitalHub",
                "hospital": self._hospital, "machine": self._target.label(),
                "created": (thread or {}).get("created", ""), "updated": now}

    def _panel_run(self, kind: str, work) -> None:
        def run():
            try:
                result = ("ok", work())
            except pl.PanelError as exc:
                result = ("err", exc)
            except Exception as exc:
                result = ("err", pl.PanelError(f"Błąd połączenia z panelem "
                                               f"({type(exc).__name__}).", retry=True))
            self._panel_result.emit(kind, result)
        threading.Thread(target=run, name=f"panel-{kind}", daemon=True).start()

    def _panel_push(self, *, link=None) -> None:
        """The thread's new messages to the panel (all of them when linking)."""
        if self._session_id is None or self._panel_pushing:
            return
        if link is None and not self._panel_linked():
            return
        import panel_link
        if panel_link.ensure_ids(self._log):
            self._sync_thread()
        after = None if link is not None else self._panel.get("sent")
        messages = panel_link.wire_messages(self._log, after)
        if link is None and not messages:
            return
        meta, api = self._thread_meta(), self._panel_api
        last = messages[-1]["id"] if messages else self._panel.get("sent")
        self._panel_pushing = True
        # A new panel conversation made from this thread shows its messages
        # there too ("wgraj", contract 2026-12-17) — as moving it to the panel.
        upload = link == "nowa"
        self._panel_run("push", lambda: (api.push(meta, messages, link=link, upload=upload),
                                         link, last))

    def _panel_context_then(self, deliver) -> None:
        """Before a turn: the panel's context (3 s at most), then `deliver(block)`."""
        api, tid, since = self._panel_api, self._session_id, self._panel.get("last_id")
        self._panel_deliver = deliver
        self._panel_run("context", lambda: api.context(tid, since))

    def _panel_check_new(self) -> None:
        if not self._panel_linked() or self._busy or self._ended:
            return
        api, tid, since = self._panel_api, self._session_id, self._panel.get("last_id")
        self._panel_run("poll", lambda: api.context(tid, since))

    def _on_panel_result(self, kind: str, result) -> None:
        status, value = result
        if kind == "context":
            deliver, self._panel_deliver = getattr(self, "_panel_deliver", None), None
            block, note = "", ""
            if status == "ok" and isinstance(value, dict):
                if value.get("polaczony"):
                    self._panel_turn = value
                    block = pl.context_block(value, fresh=self._panel_fresh)
                    note = pl.context_summary(value, fresh=self._panel_fresh)
                    self._panel_error = ""
                else:
                    self._panel_unlinked_there()
            elif status == "err":
                self._panel_error = str(value)
                # Said where the owner looks, not only on the button: the
                # question went without the panel (owner, 2026-12-17).
                note = (f"Panel nie odpowiedział ({value}) — to pytanie poszło bez "
                        "kontekstu z panelu. Claude może sam przeczytać rozmowę "
                        "(narzędzie panel_rozmowa), gdy panel wróci.")
            self._panel_show()
            if deliver is not None and not self._ended:
                deliver(block)
                if note:
                    self._bubble(note, "info" if status == "ok" else "error")
            return
        if kind == "poll":
            if status == "ok" and isinstance(value, dict):
                if value.get("polaczony"):
                    self._panel_new = len(value.get("nowe") or []) + int(value.get("pominieto") or 0)
                    self._panel.update(title=(value.get("czat") or {}).get("tytul")
                                       or self._panel.get("title"))
                    self._panel_error = ""
                else:
                    self._panel_unlinked_there()
            self._panel_show()
            return
        if kind == "push":
            self._panel_pushing = False
            if status == "err":
                self._panel_error = str(value)
                if not value.retry and value.status == 409:
                    self._bubble(f"Panel: {value} Wybierz rozmowę jeszcze raz (Panel → "
                                 "Połącz z rozmową…).", "error")
                elif not value.retry:
                    self._bubble(f"Panel: {value}", "error")
                self._panel_show()
                return
            answer, link, last = value
            self._panel_error = ""
            if answer.get("polaczony") and answer.get("czat"):
                chat = answer["czat"]
                was = self._panel.get("chat")
                self._panel.update(chat=chat.get("id"), title=chat.get("tytul", ""),
                                   url=chat.get("url") or answer.get("url") or "",
                                   sent=last)
                if link is not None and was != chat.get("id"):
                    # A new link: Claude gets the whole context at the next turn.
                    self._panel_fresh = True
                    self._panel.pop("last_id", None)
                    self._panel.pop("card_version", None)      # contract v2, withdrawn
                    shown = answer.get("wgrano") or 0
                    self._bubble(f"Połączono z rozmową panelu „{chat.get('tytul', '')}”. "
                                 + (f"Treść wątku widać w panelu ({_messages(shown)}). "
                                    if shown else "")
                                 + "Claude dostanie ustalenia z panelu przy następnym "
                                   "pytaniu.", "info")
            elif link == "":
                self._panel = {}
                self._panel_new = 0
                self._bubble("Wątek odłączony od rozmowy panelu.", "info")
            else:
                self._panel["sent"] = last
            self._panel_save()
            self._panel_show()

    def _panel_unlinked_there(self) -> None:
        """The panel says the thread is no longer linked (unlinked there)."""
        if self._panel_linked():
            self._bubble("Panel: ten wątek nie jest już połączony z rozmową panelu "
                         "(rozłączono go w panelu).", "info")
        self._panel = {}
        self._panel_new = 0
        self._panel_save()

    def _panel_save(self) -> None:
        if self._store is not None and self._saved and self._session_id:
            try:
                self._store.set_panel(self._session_id, self._panel or None)
            except Exception:
                pass

    # -- hooks of the conversation ----------------------------------------------

    def _panel_turn_done(self, ok: bool) -> None:
        """A turn ended: what Claude got is remembered, the news goes to the panel."""
        ctx, self._panel_turn = self._panel_turn, None
        if ok and ctx is not None:
            self._panel["last_id"] = ctx.get("ostatnia_id")
            self._panel_fresh = False
            self._panel_new = 0
            self._panel_save()
            self._panel_show()
        if self._panel_linked():
            self._panel_push()

    def _panel_tool(self, name: str, arguments: dict):
        """Server thread: panel_rozmowa."""
        return self._panel_api.panel_tool(name, arguments, self._session_id,
                                          self._panel_linked())
