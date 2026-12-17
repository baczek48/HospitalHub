"""Okno „Stan bazy” (2026-12-10): zbieranie stanu bazy Oracle z karty SSH i wysyłka do panelu AMMS.

Logika (polecenia na maszynie, paczka, panel, kolejka) jest w ``obserwatorium.py``; tu tylko wątek i wygląd:
kroki z postępem, potem podsumowanie dnia (poziom, kafle, „Wymaga uwagi”, termin następnej wizyty) i przyciski
Otwórz raport / Otwórz w panelu. Kolory w palecie ciemnej – motyw jasny podmienia je sam (ui.theme.remap).

HospitalHub Portable (2026-12-15): panelu nie widać ze zdalnej maszyny – ostatni krok zapisuje plik, a przyciski
Pokaż w folderze / Kopiuj plik / Zapisz jako… pomagają go przenieść. ``SendFilesDialog`` (Plik → „Wyślij stan bazy
z pliku do panelu AMMS…” w głównym HospitalHub) wysyła taki plik do panelu.
"""
from __future__ import annotations

import os
import subprocess
import threading
import traceback
from datetime import datetime

from PyQt6.QtCore import QMimeData, QStandardPaths, Qt, QThread, QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import QDesktopServices, QGuiApplication
from PyQt6.QtWidgets import (QCheckBox, QDialog, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
                             QPlainTextEdit, QPushButton, QScrollArea, QSizePolicy, QVBoxLayout, QWidget)

import config
import obserwatorium as obs

LEVEL = {  # kolor, tło, ramka, słowo
    "ok": ("#3fb950", "#0d1f0d", "#1b3d1b", "W porządku"),
    "warn": ("#d29922", "#2a2515", "#5c4a1e", "Ostrzeżenie"),
    "crit": ("#f85149", "#2d1117", "#5a2020", "Awaria"),
    "unknown": ("#8b949e", "#161b22", "#30363d", "Nie sprawdzono"),
}
STEPS = [("konto", "Konto i katalog na maszynie"), ("program", "Program HH Obserwatorium"),
         ("zbieranie", "Zbieranie danych z bazy"), ("pobieranie", "Pobranie wyniku"),
         ("panel", "Wysyłka do panelu AMMS")]
STEP_FILE = "Zapis pliku dla panelu AMMS"          # Portable: ostatni krok to plik, nie wysyłka
SPIN = "◐◓◑◒"

BTN = ("QPushButton{background:#151b23;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;"
       "padding:5px 14px;font-size:12px;}QPushButton:hover{background:#1c2433;border-color:#484f58;}"
       "QPushButton:disabled{color:#484f58;border-color:#21262d;}")
BTN_MAIN = ("QPushButton{background:#238636;color:#ffffff;border:1px solid #2ea043;border-radius:6px;"
            "padding:5px 14px;font-size:12px;font-weight:600;}QPushButton:hover{background:#2ea043;}"
            "QPushButton:disabled{background:#161b22;color:#484f58;border-color:#21262d;}")


def _lvl(p: str):
    return LEVEL.get(p, LEVEL["unknown"])


def _label(text: str = "", style: str = "", wrap: bool = False) -> QLabel:
    lab = QLabel(text)
    if style:
        lab.setStyleSheet(style)
    lab.setWordWrap(wrap)
    lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lab


def _esc(s) -> str:
    return (str(s or "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _date_pl(iso_day: str | None) -> str:
    try:
        return datetime.strptime(iso_day or "", "%Y-%m-%d").strftime("%d.%m.%Y")
    except ValueError:
        return iso_day or "—"


class _CollectWorker(QThread):
    progress = pyqtSignal(str, str)
    need_confirm = pyqtSignal(dict)
    need_dbs = pyqtSignal(dict)
    done = pyqtSignal(dict)
    failed = pyqtSignal(str, str)

    def __init__(self, client, pyz_path, hospital, machine, address, login, hh_version, to_file=False):
        super().__init__()
        self._to_file = to_file
        self._client, self._pyz_path = client, pyz_path
        self._hospital, self._machine, self._address, self._login = hospital, machine, address, login
        self._hh_version = hh_version
        self._cancel = threading.Event()
        self._answer = threading.Event()
        self._answer_ok = False
        self._dbs_answer = threading.Event()
        self._dbs_chosen = None

    def answer_dbs(self, chosen) -> None:
        """Bazy zaznaczone w oknie (lista nazw) albo None – przerwij."""
        self._dbs_chosen = chosen
        self._dbs_answer.set()

    def _choose(self, info: dict):
        if len(info.get("dbs") or []) < 2:
            return None                        # jedna baza (albo żadna wykryta) – nie ma czego wybierać
        self.need_dbs.emit(info)
        self._dbs_answer.wait()
        if self._cancel.is_set() or self._dbs_chosen is None:
            raise obs.Cancelled()
        return self._dbs_chosen

    def answer(self, ok: bool) -> None:
        self._answer_ok = ok
        self._answer.set()

    def cancel(self) -> None:
        self._cancel.set()
        self._answer.set()
        self._dbs_answer.set()

    def _ask(self, info: dict) -> bool:
        self.need_confirm.emit(info)
        self._answer.wait()
        return self._answer_ok and not self._cancel.is_set()

    def run(self):
        try:
            with open(self._pyz_path, "rb") as f:
                pyz = f.read()
            remote = obs.ParamikoRemote(self._client, self._cancel)
            payload, output, info = obs.collect(remote, pyz, self._hospital, self.progress.emit, self._ask,
                                                self._choose)
            payload = obs.enrich(payload, self._hospital, self._machine, self._address, self._login, self._hh_version)
            result = {"payload": payload, "output": output, "info": info, "html": "", "sent": False,
                      "send_error": "", "view": None, "queued": 0, "flushed": 0, "configured": False}
            try:
                result["html"] = str(obs.save_report(payload))
            except OSError as e:
                result["save_error"] = str(e)
            if self._to_file:                   # Portable: panel jest na komputerze technika – plik do przeniesienia
                self.progress.emit("panel", "Zapisuję plik")
                try:
                    result["file"] = str(obs.export_file(payload))
                except OSError as e:
                    result["file_error"] = str(e)
                self.done.emit(result)
                return
            cfg = config.load_obs_panel()
            if cfg["url"]:
                result["configured"] = True
                self.progress.emit("panel", "Wysyłam do %s" % cfg["url"])
                try:
                    answer = obs.send(payload, cfg["url"], cfg["key"])
                    result.update(sent=True, view=obs.view_url(cfg["url"], answer), answer=answer)
                    result["flushed"], result["queued"] = obs.flush_queue(cfg["url"], cfg["key"])
                except obs.ObsError as e:
                    result["send_error"] = str(e)
            if not result["sent"]:
                obs.queue(payload)
                result["queued"] = len(obs.queued())
            self.done.emit(result)
        except obs.Cancelled:
            self.failed.emit("Przerwano.", "")
        except obs.ObsError as e:
            self.failed.emit(str(e), e.details)
        except Exception as e:  # noqa: BLE001 – każdy błąd ma trafić do okna, nie do pustki wątku
            self.failed.emit("Nieoczekiwany błąd: %s" % e, traceback.format_exc()[-3000:])


class _Task(QThread):
    """Jedna funkcja w tle (sprawdzenie panelu, wysyłka kolejki)."""
    ok = pyqtSignal(object)
    err = pyqtSignal(str)

    def __init__(self, fn):
        super().__init__()
        self._fn = fn

    def run(self):
        try:
            self.ok.emit(self._fn())
        except obs.ObsError as e:
            self.err.emit(str(e))
        except Exception as e:  # noqa: BLE001
            self.err.emit("Błąd: %s" % e)


class PanelSettingsDialog(QDialog):
    """Adres panelu AMMS i klucz HospitalHub (z ustawień panelu)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Panel serwisowy AMMS — połączenie")
        self.setMinimumWidth(520)
        self.setStyleSheet("QDialog{background:#0d1117;}QLabel{color:#c9d1d9;font-size:12px;}"
                           "QLineEdit{background:#151b23;color:#e6edf3;border:1px solid #30363d;border-radius:6px;"
                           "padding:5px 8px;font-size:12px;}QLineEdit:focus{border-color:#1f6feb;}")
        cfg = config.load_obs_panel()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 14)
        lay.setSpacing(8)
        # 2026-12-17 (owner): one place for the panel's address and key — the
        # "Stan bazy" visits and the Claude threads linked with the panel use it.
        lay.addWidget(_label("Adres panelu serwisowego AMMS i klucz HospitalHub — wspólne dla "
                             "wysyłki <b>Stanu bazy</b> i łączenia wątków Claude'a z rozmowami "
                             "panelu. Klucz znajdziesz w panelu: Ustawienia → HospitalHub.",
                             wrap=True))
        lay.addWidget(_label("Adres panelu", "color:#8b949e;"))
        self._url = QLineEdit(cfg["url"] or obs.DEFAULT_PANEL)
        lay.addWidget(self._url)
        lay.addWidget(_label("Klucz HospitalHub", "color:#8b949e;"))
        row = QHBoxLayout()
        self._key = QLineEdit(cfg["key"])
        self._key.setEchoMode(QLineEdit.EchoMode.Password)
        show = QPushButton("Pokaż")
        show.setStyleSheet(BTN)
        show.setCheckable(True)
        show.toggled.connect(lambda on: self._key.setEchoMode(
            QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password))
        row.addWidget(self._key, 1)
        row.addWidget(show)
        lay.addLayout(row)
        self._info = _label("", "color:#8b949e;", wrap=True)
        lay.addWidget(self._info)
        btns = QHBoxLayout()
        self._check = QPushButton("Sprawdź połączenie")
        self._check.setStyleSheet(BTN)
        self._check.clicked.connect(self._ping)
        self._flush = QPushButton()
        self._flush.setStyleSheet(BTN)
        self._flush.clicked.connect(self._send_queue)
        save, cancel = QPushButton("Zapisz"), QPushButton("Anuluj")
        save.setStyleSheet(BTN_MAIN)
        cancel.setStyleSheet(BTN)
        save.clicked.connect(self._save)
        cancel.clicked.connect(self.reject)
        btns.addWidget(self._check)
        btns.addWidget(self._flush)
        btns.addStretch()
        btns.addWidget(cancel)
        btns.addWidget(save)
        lay.addLayout(btns)
        self._task = None
        self._refresh_queue()

    def _refresh_queue(self):
        n = len(obs.queued())
        self._flush.setText("Wyślij czekające (%d)" % n)
        self._flush.setVisible(n > 0)

    def _run(self, fn, ok, busy):
        if self._task is not None and self._task.isRunning():
            return
        self._info.setText(busy)
        self._info.setStyleSheet("color:#8b949e;")
        self._task = _Task(fn)
        self._task.ok.connect(ok)
        self._task.err.connect(lambda m: (self._info.setText("× " + m), self._info.setStyleSheet("color:#f85149;")))
        self._task.start()

    def _ping(self):
        url, key = self._url.text(), self._key.text().strip()
        self._run(lambda: obs.ping(url, key), self._ping_ok, "Sprawdzam…")

    def _ping_ok(self, r):
        self._info.setStyleSheet("color:#3fb950;")
        self._info.setText("✓ Panel odpowiada%s." % ((" — " + _esc(r.get("panel"))) if r.get("panel") else ""))

    def _send_queue(self):
        url, key = self._url.text(), self._key.text().strip()
        self._run(lambda: obs.flush_queue(url, key), self._sent, "Wysyłam czekające wizyty…")

    def _sent(self, r):
        sent, left = r
        self._info.setStyleSheet("color:#3fb950;" if not left else "color:#d29922;")
        self._info.setText("Wysłano %d, zostało %d%s" % (sent, left, " (panel nie przyjął — sprawdź połączenie)"
                                                          if left else "."))
        self._refresh_queue()

    def _save(self):
        config.save_obs_panel(obs.normalize_url(self._url.text()), self._key.text().strip())
        self.accept()

    def done(self, r):
        t = self._task
        if t is not None and t.isRunning():
            from ui.thread_retire import retire_thread
            retire_thread(t, disconnect=(t.ok, t.err))
        super().done(r)


class ObsDialog(QDialog):
    """Jedno zbieranie z jednej karty SSH. Nie blokuje terminala (okno niemodalne)."""

    def __init__(self, parent, client, hospital: str, machine: str, address: str, login: str):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle("Stan bazy — %s" % (hospital or machine))
        self.setMinimumSize(640, 460)
        self.resize(760, 720)
        self.setStyleSheet("QDialog{background:#0d1117;}QLabel{color:#c9d1d9;}"
                           "QScrollArea{border:none;background:transparent;}")
        self._client, self._hospital, self._machine = client, hospital, machine
        self._address, self._login = address, login
        self._portable = obs.portable()
        self._result = None
        self._worker = None
        self._spin_i = 0
        self._current = None

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 12)
        root.setSpacing(10)
        root.addWidget(_label("Stan bazy → plik dla panelu AMMS" if self._portable else "Stan bazy → panel AMMS",
                              "color:#e6edf3;font-size:17px;font-weight:600;"))
        root.addWidget(_label("%s · %s (%s@%s) · tylko odczyt: stałe zapytania SELECT i zajętość dysków"
                              % (_esc(hospital or "—"), _esc(machine), _esc(login), _esc(address)),
                              "color:#8b949e;font-size:12px;", wrap=True))

        # kroki
        steps = QFrame()
        steps.setStyleSheet("QFrame{background:#161b22;border:1px solid #21262d;border-radius:8px;}"
                            "QLabel{border:none;background:transparent;}")
        grid = QGridLayout(steps)
        grid.setContentsMargins(12, 8, 12, 8)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(4)
        self._steps = {}
        for i, (key, text) in enumerate(STEPS):
            if key == "panel" and self._portable:
                text = STEP_FILE
            ico = _label("○", "color:#484f58;font-size:14px;")
            ico.setFixedWidth(18)
            name = _label(text, "color:#8b949e;font-size:12px;")
            detail = _label("", "color:#6e7681;font-size:12px;")
            grid.addWidget(ico, i, 0)
            grid.addWidget(name, i, 1)
            grid.addWidget(detail, i, 2)
            self._steps[key] = (ico, name, detail)
        grid.setColumnStretch(2, 1)
        root.addWidget(steps)

        # pierwsze zbieranie: zgoda na wgranie programu
        self._confirm = QFrame()
        self._confirm.setStyleSheet("QFrame{background:#0f2535;border:1px solid #1f3a5f;border-radius:8px;}"
                                    "QLabel{border:none;background:transparent;}")
        cl = QVBoxLayout(self._confirm)
        cl.setContentsMargins(12, 10, 12, 10)
        self._confirm_text = _label("", "color:#c9d1d9;font-size:12px;", wrap=True)
        cl.addWidget(self._confirm_text)
        cb = QHBoxLayout()
        self._btn_install = QPushButton("Wgraj i zbierz")
        self._btn_install.setStyleSheet(BTN_MAIN)
        self._btn_install.clicked.connect(lambda: self._answer(True))
        no = QPushButton("Anuluj")
        no.setStyleSheet(BTN)
        no.clicked.connect(lambda: self._answer(False))
        cb.addWidget(self._btn_install)
        cb.addWidget(no)
        cb.addStretch()
        cl.addLayout(cb)
        self._confirm.hide()
        root.addWidget(self._confirm)

        # wybór baz przed zbieraniem (zapamiętany dla maszyny, do zmiany przy każdym zbieraniu)
        self._dbs = QFrame()
        self._dbs.setStyleSheet("QFrame{background:#0f2535;border:1px solid #1f3a5f;border-radius:8px;}"
                                "QLabel,QCheckBox{border:none;background:transparent;color:#c9d1d9;font-size:12px;}"
                                "QCheckBox::indicator{width:13px;height:13px;border:1px solid #484f58;"
                                "border-radius:3px;background:#0d1117;}"
                                "QCheckBox::indicator:checked{background:#2f81f7;border-color:#58a6ff;}")
        dl = QVBoxLayout(self._dbs)
        dl.setContentsMargins(12, 10, 12, 10)
        dl.addWidget(_label("<b>Które bazy zbadać?</b> Wybór zostanie zapamiętany dla tej maszyny.",
                            "color:#c9d1d9;font-size:12px;", wrap=True))
        self._dbs_grid = QGridLayout()
        self._dbs_grid.setHorizontalSpacing(18)
        dl.addLayout(self._dbs_grid)
        db = QHBoxLayout()
        self._btn_dbs_go = QPushButton("Zbierz")
        self._btn_dbs_go.setStyleSheet(BTN_MAIN)
        self._btn_dbs_go.clicked.connect(self._dbs_ok)
        for text, state in (("Wszystkie", True), ("Żadna", False)):
            b = QPushButton(text)
            b.setStyleSheet(BTN)
            b.clicked.connect(lambda _=False, st=state: [c.setChecked(st) for c in self._db_boxes])
            db.addWidget(b)
        no = QPushButton("Anuluj")
        no.setStyleSheet(BTN)
        no.clicked.connect(lambda: self._dbs_done(None))
        db.addStretch()
        db.addWidget(self._btn_dbs_go)
        db.addWidget(no)
        dl.addLayout(db)
        self._db_boxes = []
        self._dbs.hide()
        root.addWidget(self._dbs)

        # wynik
        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._body = QWidget()
        self._body.setStyleSheet("background:transparent;")
        self._body_lay = QVBoxLayout(self._body)
        self._body_lay.setContentsMargins(0, 0, 4, 0)
        self._body_lay.setSpacing(8)
        self._body_lay.addStretch()
        self._scroll.setWidget(self._body)
        root.addWidget(self._scroll, 1)

        self._details = QPlainTextEdit()
        self._details.setReadOnly(True)
        self._details.setStyleSheet("QPlainTextEdit{background:#010409;color:#8b949e;border:1px solid #21262d;"
                                    "border-radius:6px;font-family:Consolas,monospace;font-size:11px;}")
        self._details.setMaximumHeight(180)
        self._details.hide()
        root.addWidget(self._details)

        # przyciski
        bar = QHBoxLayout()
        self._btn_report = QPushButton("Otwórz raport")
        self._btn_panel = QPushButton("Otwórz w panelu")
        self._btn_settings = QPushButton("Ustawienia panelu…")
        self._btn_details = QPushButton("Szczegóły")
        self._btn_again = QPushButton("Zbierz ponownie")
        self._btn_close = QPushButton("Przerwij")
        # Portable: plik do przeniesienia na komputer z panelem
        self._btn_show = QPushButton("Pokaż w folderze")
        self._btn_copy = QPushButton("Kopiuj plik")
        self._btn_copy.setToolTip("Plik do schowka – wklej go w Eksploratorze na swoim komputerze\n"
                                  "(pulpit zdalny przenosi pliki przez schowek)")
        self._btn_save_as = QPushButton("Zapisz jako…")
        for b in (self._btn_report, self._btn_settings, self._btn_details, self._btn_again, self._btn_close,
                  self._btn_show, self._btn_save_as):
            b.setStyleSheet(BTN)
        self._btn_panel.setStyleSheet(BTN_MAIN)
        self._btn_copy.setStyleSheet(BTN_MAIN)
        self._btn_report.clicked.connect(self._open_report)
        self._btn_panel.clicked.connect(self._open_panel)
        self._btn_settings.clicked.connect(self._settings)
        self._btn_show.clicked.connect(self._show_file)
        self._btn_copy.clicked.connect(self._copy_file)
        self._btn_save_as.clicked.connect(self._save_file_as)
        self._btn_details.setCheckable(True)
        self._btn_details.toggled.connect(self._details.setVisible)
        self._btn_again.clicked.connect(self.start)
        self._btn_close.clicked.connect(self._close_or_cancel)
        self._btn_settings.setVisible(not self._portable)
        for b in (self._btn_report, self._btn_panel, self._btn_copy, self._btn_show, self._btn_save_as,
                  self._btn_settings, self._btn_details):
            bar.addWidget(b)
        bar.addStretch()
        bar.addWidget(self._btn_again)
        bar.addWidget(self._btn_close)
        root.addLayout(bar)

        self._spin = QTimer(self)
        self._spin.setInterval(150)
        self._spin.timeout.connect(self._tick)
        self._set_buttons(running=True)

    # ── przebieg ─────────────────────────────────────────────────────
    def start(self):
        if self._worker is not None and self._worker.isRunning():
            return
        pyz = obs.bundled_pyz()
        self._clear_body()
        for key, _ in STEPS:
            self._mark(key, "wait", "")
        if not pyz:
            self._fail("Ta wersja HospitalHub nie ma dołączonego programu HH Obserwatorium.", "")
            return
        try:
            from app_version import VERSION
        except Exception:
            VERSION = "dev"
        self._result = None
        self._current = None
        self._details.setPlainText("")
        self._worker = _CollectWorker(self._client, pyz, self._hospital, self._machine, self._address,
                                      self._login, VERSION, to_file=self._portable)
        self._worker.progress.connect(self._on_progress)
        self._worker.need_confirm.connect(self._on_confirm)
        self._worker.need_dbs.connect(self._on_dbs)
        self._worker.done.connect(self._on_done)
        self._worker.failed.connect(self._fail)
        self._set_buttons(running=True)
        self._spin.start()
        self._worker.start()

    def _on_progress(self, key: str, text: str):
        if key == "log":                       # wiersz na bieżąco do Szczegółów (tryb bez Pythona)
            self._details.appendPlainText(text)
            return
        order = [k for k, _ in STEPS]
        if self._current and self._current != key and order.index(self._current) < order.index(key):
            self._mark(self._current, "ok")
        self._current = key
        self._mark(key, "run", text)

    def _on_confirm(self, info: dict):
        if info.get("mode") == "zdalny":
            self._confirm_text.setText(
                "<b>Pierwsze zbieranie na tej maszynie.</b> Na maszynie nie ma Pythona 3 (%s) – HospitalHub "
                "<b>niczego nie instaluje</b>: zbierze stan zwykłymi poleceniami systemu (sqlplus z tymi samymi "
                "zapytaniami SELECT, df) i policzy wynik u siebie. Na maszynie zapisze tylko historię pomiarów "
                "(kilkadziesiąt KB) w <code>%s</code>, z której liczą się prognozy.%s"
                % (_esc(info.get("os") or "stary system"), _esc(info.get("dir")),
                   " Jako root sqlplus uruchomi jako właściciel Oracle." if info.get("uid") == "0" else ""))
            self._btn_install.setText("Zbierz")
            self._confirm.show()
            return
        self._btn_install.setText("Wgraj i zbierz")
        self._confirm_text.setText(
            "<b>Pierwsze zbieranie na tej maszynie.</b> HospitalHub wgra program HH Obserwatorium (ok. 110 KB) do "
            "<code>%s</code> jako <b>%s</b>. Tam zostanie też historia pomiarów (kilkaset KB), z której liczą się "
            "prognozy. Program tylko czyta: stałe zapytania SELECT do bazy i zajętość dysków; w bazie nic nie zmienia."
            "%s" % (_esc(info.get("dir")), _esc(info.get("user")),
                    " Jako root przejdzie sam na właściciela Oracle." if info.get("uid") == "0" else ""))
        self._confirm.show()

    def _machine_key(self) -> str:
        return "%s@%s" % (self._login, self._address)

    def _on_dbs(self, info: dict):
        for c in self._db_boxes:
            self._dbs_grid.removeWidget(c)
            c.deleteLater()
        self._db_boxes = []
        saved = config.load_obs_dbs(self._machine_key())
        known, chosen = set(saved["known"]), set(saved["chosen"])
        for i, d in enumerate(info.get("dbs") or []):
            c = QCheckBox(d["name"] + ("" if d.get("running") else "  (nie działa)"))
            c.setProperty("db", d["name"])
            c.setChecked(d["name"] in chosen or d["name"] not in known)   # nowa baza – zaznaczona
            c.toggled.connect(self._dbs_count)
            self._dbs_grid.addWidget(c, i // 4, i % 4)
            self._db_boxes.append(c)
        self._dbs_count()
        self._dbs.show()

    def _dbs_count(self):
        n = sum(1 for c in self._db_boxes if c.isChecked())
        self._btn_dbs_go.setEnabled(n > 0)
        self._btn_dbs_go.setText("Zbierz (%d z %d)" % (n, len(self._db_boxes)))

    def _dbs_ok(self):
        chosen = [c.property("db") for c in self._db_boxes if c.isChecked()]
        config.save_obs_dbs(self._machine_key(), chosen, [c.property("db") for c in self._db_boxes])
        self._dbs_done(chosen)

    def _dbs_done(self, chosen):
        self._dbs.hide()
        if self._worker is not None:
            self._worker.answer_dbs(chosen)

    def _answer(self, ok: bool):
        self._confirm.hide()
        if self._worker is not None:
            self._worker.answer(ok)

    def _on_done(self, r: dict):
        self._spin.stop()
        self._result = r
        if self._current and self._current != "panel":
            self._mark(self._current, "ok")
        if self._portable:
            if r.get("file"):
                self._mark("panel", "ok", os.path.basename(r["file"]))
            else:
                self._mark("panel", "err", "nie zapisano: %s" % (r.get("file_error") or "?"))
        elif r["sent"]:
            extra = (" · wysłano też %d z kolejki" % r["flushed"]) if r.get("flushed") else ""
            self._mark("panel", "ok", "przyjęto%s" % extra)
        elif not r["configured"]:
            self._mark("panel", "skip", "panel nieustawiony — wynik czeka w kolejce (%d)" % r["queued"])
        else:
            self._mark("panel", "err", "nie wysłano — czeka w kolejce (%d)" % r["queued"])
        live = self._details.toPlainText().strip()
        self._details.setPlainText(((live + "\n\n") if live else "") + (r.get("output") or ""))
        self._render(r)
        self._set_buttons(running=False)

    def _fail(self, message: str, details: str):
        self._spin.stop()
        if self._current:
            self._mark(self._current, "err", "")
        self._clear_body()
        box = QFrame()
        box.setStyleSheet("QFrame{background:#2d1117;border:1px solid #5a2020;border-radius:8px;}"
                          "QLabel{border:none;background:transparent;}")
        bl = QVBoxLayout(box)
        bl.setContentsMargins(12, 10, 12, 10)
        bl.addWidget(_label("× " + _esc(message), "color:#f85149;font-size:13px;font-weight:600;", wrap=True))
        if details:
            bl.addWidget(_label("Wyjście z maszyny – poniżej, w Szczegółach.", "color:#8b949e;font-size:12px;"))
        self._body_lay.insertWidget(0, box)
        live = self._details.toPlainText().strip()
        if details:
            self._details.setPlainText(((live + "\n\n") if live else "") + details)
        if details or live:
            self._btn_details.setChecked(True)  # także po „Przerwij”: widać, na czym stanęło
        self._dbs.hide()
        self._confirm.hide()
        self._set_buttons(running=False)

    # ── wygląd wyniku ────────────────────────────────────────────────
    def _render(self, r: dict):
        p = r["payload"]
        s = p.get("podsumowanie") or {}
        m = p.get("maszyna") or {}
        col, bg, bd, word = _lvl(s.get("poziom"))
        self._clear_body()
        lay = self._body_lay

        head = QFrame()
        head.setStyleSheet("QFrame{background:%s;border:1px solid %s;border-radius:8px;}"
                           "QLabel{border:none;background:transparent;}" % (bg, bd))
        hl = QVBoxLayout(head)
        hl.setContentsMargins(14, 10, 14, 10)
        hl.setSpacing(2)
        top = QHBoxLayout()
        top.addWidget(_label("%s  %s" % ({"ok": "✓", "warn": "!", "crit": "×"}.get(s.get("poziom"), "?"), word),
                             "color:%s;font-size:16px;font-weight:700;" % col))
        top.addStretch()
        top.addWidget(_label("stan na %s" % _esc(_date_pl(p.get("dzien"))) +
                             (", " + _esc((p.get("zebrano") or "")[11:16]) if p.get("zebrano") else ""),
                             "color:#8b949e;font-size:12px;"))
        hl.addLayout(top)
        hl.addWidget(_label("<b>%s</b> · %s · bazy: %s" % (_esc(m.get("host")), _esc(m.get("os")),
                                                          _esc(", ".join(m.get("bazy") or []) or "nie wykryto")),
                            "color:#c9d1d9;font-size:12px;", wrap=True))
        lay.insertWidget(lay.count() - 1, head)

        tiles = s.get("kluczowe") or []
        if tiles:
            w = QWidget()
            g = QGridLayout(w)
            g.setContentsMargins(0, 0, 0, 0)
            g.setSpacing(8)
            for c in range(3):
                g.setColumnStretch(c, 1)
            for i, k in enumerate(tiles):
                kc = _lvl(k.get("poziom"))[0]
                t = QFrame()
                t.setStyleSheet("QFrame{background:#161b22;border:1px solid #21262d;border-left:3px solid %s;"
                                "border-radius:6px;}QLabel{border:none;background:transparent;}" % kc)
                tl = QVBoxLayout(t)
                tl.setContentsMargins(10, 6, 10, 6)
                tl.setSpacing(0)
                tl.addWidget(_label(_esc(k.get("etykieta")), "color:#8b949e;font-size:11px;"))
                tl.addWidget(_label(_esc(k.get("wartosc")), "color:#e6edf3;font-size:15px;font-weight:600;"))
                tl.addWidget(_label(_esc(k.get("opis")) or " ", "color:#8b949e;font-size:11px;"))
                t.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
                g.addWidget(t, i // 3, i % 3)
            lay.insertWidget(lay.count() - 1, w)

        rows = [(x["poziom"], "<b>%s</b>%s · %s" % (_esc(_lvl(x["poziom"])[3]),
                                                     (" · " + _esc(x.get("cel"))) if x.get("cel") else "",
                                                     _esc(x.get("tekst"))))
                for x in s.get("problemy") or []]
        rows += [(x["poziom"], "<b>Prognoza</b> · %s – %s" % (_esc(x.get("tytul")), _esc(x.get("tekst"))))
                 for x in s.get("prognozy") or []]
        lay.insertWidget(lay.count() - 1, _label("Wymaga uwagi", "color:#e6edf3;font-size:13px;font-weight:600;"
                                                                 "margin-top:4px;"))
        if not rows:
            rows = [("ok", "Wszystko w normie, żadna prognoza nie zbliża się do progów.")]
        for lvl, html in rows[:8]:
            row = _label(html, "color:#c9d1d9;font-size:12px;background:#161b22;border-left:3px solid %s;"
                               "border-radius:4px;padding:5px 8px;" % _lvl(lvl)[0], wrap=True)
            lay.insertWidget(lay.count() - 1, row)
        if len(rows) > 8:
            lay.insertWidget(lay.count() - 1, _label("… i %d więcej w raporcie" % (len(rows) - 8),
                                                     "color:#8b949e;font-size:12px;"))
        if s.get("zajrzyj_do"):
            lay.insertWidget(lay.count() - 1, _label(
                "<b>Zajrzyj najpóźniej: %s</b> – %s" % (_esc(_date_pl(s["zajrzyj_do"])), _esc(s.get("zajrzyj_powod"))),
                "color:#c9d1d9;font-size:12px;background:#0f2535;border:1px solid #1f3a5f;border-radius:6px;"
                "padding:7px 10px;", wrap=True))
        lay.insertWidget(lay.count() - 1, self._panel_line(r))

    def _panel_line(self, r: dict) -> QLabel:
        if self._portable:
            if not r.get("file"):
                return _label("× Nie zapisano pliku dla panelu: %s" % _esc(r.get("file_error") or "?"),
                              "color:#f85149;font-size:12px;", wrap=True)
            lab = _label(
                "<b>Plik dla panelu AMMS:</b> %s<br>Przenieś go na komputer z panelem — <b>Kopiuj plik</b> i wklej "
                "w Eksploratorze na swoim komputerze (pulpit zdalny przenosi pliki przez schowek) albo <b>Zapisz "
                "jako…</b> na udziale — i wyślij w HospitalHub: <b>Plik → Wyślij stan bazy z pliku do panelu "
                "AMMS…</b>" % _esc(os.path.basename(r["file"])),
                "color:#c9d1d9;font-size:12px;background:#0f2535;border:1px solid #1f3a5f;border-radius:6px;"
                "padding:7px 10px;", wrap=True)
            lab.setToolTip(r["file"])
            return lab
        if r["sent"]:
            plac = (r.get("answer") or {}).get("placowka") or r["payload"].get("placowka") or ""
            return _label("✓ W panelu AMMS: %s, dzień %s." % (_esc(plac), _esc(_date_pl(r["payload"].get("dzien")))),
                          "color:#3fb950;font-size:12px;", wrap=True)
        if not r["configured"]:
            return _label("ⓘ Panel AMMS nie jest jeszcze ustawiony. Wynik czeka w kolejce i pójdzie do panelu, gdy go "
                          "ustawisz (Ustawienia panelu…). Raport dnia możesz już otworzyć.",
                          "color:#8b949e;font-size:12px;", wrap=True)
        return _label("! %s Wynik czeka w kolejce (%d) — pójdzie przy następnym zbieraniu albo z Ustawień panelu."
                      % (_esc(r["send_error"]), r["queued"]), "color:#d29922;font-size:12px;", wrap=True)

    def _clear_body(self):
        while self._body_lay.count() > 1:
            item = self._body_lay.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()

    def _mark(self, key: str, state: str, detail: str | None = None):
        ico, name, det = self._steps[key]
        glyph, color, text_color = {"wait": ("○", "#484f58", "#8b949e"), "run": (SPIN[0], "#58a6ff", "#e6edf3"),
                                    "ok": ("✓", "#3fb950", "#c9d1d9"), "err": ("×", "#f85149", "#f85149"),
                                    "skip": ("–", "#8b949e", "#8b949e")}[state]
        ico.setText(glyph)
        ico.setStyleSheet("color:%s;font-size:14px;" % color)
        name.setStyleSheet("color:%s;font-size:12px;" % text_color)
        if detail is not None:
            det.setText(_esc(detail))

    def _tick(self):
        if self._current:
            self._spin_i = (self._spin_i + 1) % len(SPIN)
            ico = self._steps[self._current][0]
            if ico.text() in SPIN:
                ico.setText(SPIN[self._spin_i])

    def _set_buttons(self, running: bool):
        r = self._result
        self._btn_report.setEnabled(not running and bool(r and r.get("html")))
        self._btn_panel.setEnabled(not running and bool(r and r.get("view")))
        self._btn_panel.setVisible(not running and bool(r and r.get("view")))
        self._btn_again.setVisible(not running)
        self._btn_close.setText("Przerwij" if running else "Zamknij")
        has_file = self._portable and not running and bool(r and r.get("file"))
        for b in (self._btn_show, self._btn_copy, self._btn_save_as):
            b.setVisible(has_file)

    # ── przyciski ────────────────────────────────────────────────────
    def _open_report(self):
        if self._result and self._result.get("html"):
            QDesktopServices.openUrl(QUrl.fromLocalFile(self._result["html"]))

    def _open_panel(self):
        if self._result and self._result.get("view"):
            QDesktopServices.openUrl(QUrl(self._result["view"]))

    def _settings(self):
        PanelSettingsDialog(self).exec()

    def _file(self) -> str:
        f = (self._result or {}).get("file") or ""
        return f if f and os.path.isfile(f) else ""

    def _show_file(self):
        f = self._file()
        if not f:
            return
        if os.name == "nt":
            try:                                # Eksplorator z zaznaczonym plikiem
                subprocess.Popen(["explorer", "/select,", os.path.normpath(f)])
                return
            except OSError:
                pass
        QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.dirname(f)))

    def _copy_file(self):
        f = self._file()
        if not f:
            return
        QGuiApplication.clipboard().setMimeData(file_mime(f))
        self._btn_copy.setText("Skopiowano ✓")
        QTimer.singleShot(2500, lambda: self._btn_copy.setText("Kopiuj plik"))

    def _save_file_as(self):
        f = self._file()
        if not f:
            return
        target, _ = QFileDialog.getSaveFileName(self, "Zapisz plik stanu bazy",
                                                os.path.join(_start_dir(), os.path.basename(f)),
                                                "Stan bazy (*.json)")
        if target:
            try:
                with open(f, "rb") as src, open(target, "wb") as dst:
                    dst.write(src.read())
            except OSError as e:
                self._details.appendPlainText("Nie zapisano %s: %s" % (target, e))
                self._btn_details.setChecked(True)

    def _close_or_cancel(self):
        if self._worker is not None and self._worker.isRunning():
            self._worker.cancel()
            self._btn_close.setEnabled(False)
            self._btn_close.setText("Przerywam…")
            self._worker.finished.connect(lambda: (self._btn_close.setEnabled(True), self._set_buttons(False)))
            return
        self.close()

    def closeEvent(self, event):
        self._spin.stop()
        w = self._worker
        if w is not None and w.isRunning():
            # zamknięcie w trakcie: przerwij, a wątek niech dokończy sam (otwieranie kanału SSH czeka do 15 s) –
            # zniszczenie działającego QThread zabiłoby cały HospitalHub
            w.cancel()
            from ui.thread_retire import retire_thread
            retire_thread(w, disconnect=(w.progress, w.need_confirm, w.done, w.failed))
        super().closeEvent(event)


# ───────────────────────────────────────────── plik stanu bazy (Portable → komputer z panelem)

def file_mime(path: str) -> QMimeData:
    """Plik w schowku tak, jak kopiuje go Eksplorator (CF_HDROP) – pulpit zdalny przenosi go na komputer technika."""
    m = QMimeData()
    m.setUrls([QUrl.fromLocalFile(os.path.abspath(path))])
    return m


def _start_dir() -> str:
    for loc in (QStandardPaths.StandardLocation.DownloadLocation, QStandardPaths.StandardLocation.DesktopLocation):
        d = QStandardPaths.writableLocation(loc)
        if d and os.path.isdir(d):
            return d
    return os.path.expanduser("~")


class _SendFilesWorker(QThread):
    row = pyqtSignal(int, str, str, object)     # numer pliku, stan (run/ok/err/queue), tekst, wynik

    def __init__(self, items, url, key):
        super().__init__()
        self._items, self._url, self._key = list(items), url, key     # (ścieżka, paczka albo None, błąd)

    def run(self):
        for i, (_path, payload, error) in enumerate(self._items):
            if payload is None:
                self.row.emit(i, "err", error, None)
                continue
            self.row.emit(i, "run", "wysyłam…", None)
            try:
                info = {"report": "", "view": None, "payload": payload}
                try:
                    info["report"] = str(obs.save_report(payload))
                except OSError:
                    pass
                try:
                    answer = obs.send(payload, self._url, self._key)
                except obs.ObsError as e:
                    if not e.conn:
                        raise
                    obs.queue(payload)          # panel nie odpowiada – pójdzie z kolejką przy następnej wysyłce
                    self.row.emit(i, "queue", "%s — czeka w kolejce" % e, info)
                    continue
                info["view"] = obs.view_url(self._url, answer)
                self.row.emit(i, "ok", "przyjęto: %s, dzień %s" % (
                    answer.get("placowka") or payload.get("placowka") or "?", _date_pl(payload.get("dzien"))), info)
            except obs.ObsError as e:
                self.row.emit(i, "err", str(e), None)
            except Exception as e:  # noqa: BLE001 – każdy błąd do okna
                self.row.emit(i, "err", "Nieoczekiwany błąd: %s" % e, None)


class SendFilesDialog(QDialog):
    """Stan bazy z pliku → panel AMMS: pliki z HospitalHub Portable albo ``*.panel.json`` z ręcznego
    ``obserwator wizyta --panel`` na maszynie. Każdy plik osobno: sprawdzony, kopia raportu u siebie, wysyłka."""

    def __init__(self, parent, items):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle("Stan bazy z pliku → panel AMMS")
        self.setMinimumWidth(620)
        self.setStyleSheet("QDialog{background:#0d1117;}QLabel{color:#c9d1d9;}")
        self._items = list(items)
        self._paths = [it[0] for it in self._items]
        self._infos = {}
        self._worker = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 14, 18, 12)
        lay.setSpacing(8)
        lay.addWidget(_label("Stan bazy z pliku → panel AMMS", "color:#e6edf3;font-size:17px;font-weight:600;"))
        lay.addWidget(_label("Plik z HospitalHub Portable albo z programu uruchomionego na maszynie "
                             "(<code>wizyta --panel</code>).", "color:#8b949e;font-size:12px;"))
        box = QFrame()
        box.setStyleSheet("QFrame{background:#161b22;border:1px solid #21262d;border-radius:8px;}"
                          "QLabel{border:none;background:transparent;}")
        grid = QGridLayout(box)
        grid.setContentsMargins(12, 8, 12, 8)
        grid.setHorizontalSpacing(10)
        self._rows = []
        for i, p in enumerate(self._paths):
            ico = _label("○", "color:#484f58;font-size:14px;")
            ico.setFixedWidth(18)
            name = _label(_esc(os.path.basename(p)), "color:#c9d1d9;font-size:12px;")
            text = _label("czeka", "color:#8b949e;font-size:12px;", wrap=True)
            text.setMinimumWidth(300)           # zawijanie liczone przy tej szerokości – bez pustych pasów w oknie
            grid.addWidget(ico, i, 0)
            grid.addWidget(name, i, 1)
            grid.addWidget(text, i, 2)
            self._rows.append((ico, text))
        grid.setColumnStretch(2, 1)
        lay.addWidget(box)
        bar = QHBoxLayout()
        self._btn_panel = QPushButton("Otwórz w panelu")
        self._btn_report = QPushButton("Otwórz raport")
        self._btn_close = QPushButton("Zamknij")
        self._btn_panel.setStyleSheet(BTN_MAIN)
        for b in (self._btn_report, self._btn_close):
            b.setStyleSheet(BTN)
        self._btn_panel.clicked.connect(lambda: self._open("view"))
        self._btn_report.clicked.connect(lambda: self._open("report"))
        self._btn_close.clicked.connect(self.close)
        for b in (self._btn_panel, self._btn_report):
            b.setVisible(False)
            bar.addWidget(b)
        bar.addStretch()
        bar.addWidget(self._btn_close)
        lay.addStretch(1)
        lay.addLayout(bar)

    def start(self):
        cfg = config.load_obs_panel()
        self._worker = _SendFilesWorker(self._items, cfg["url"], cfg["key"])
        self._worker.row.connect(self._on_row)
        self._worker.start()

    def _on_row(self, i: int, state: str, text: str, info):
        glyph, color = {"run": (SPIN[0], "#58a6ff"), "ok": ("✓", "#3fb950"), "err": ("×", "#f85149"),
                        "queue": ("!", "#d29922")}[state]
        ico, lab = self._rows[i]
        prefix = os.path.basename(self._paths[i]) + " — "      # nazwa pliku stoi już obok
        if text.startswith(prefix):
            text = text[len(prefix):]
            text = text[:1].upper() + text[1:]
        ico.setText(glyph)
        ico.setStyleSheet("color:%s;font-size:14px;" % color)
        lab.setText(_esc(text))
        lab.setStyleSheet("color:%s;font-size:12px;" % ("#c9d1d9" if state in ("run", "ok") else color))
        if info:
            self._infos[i] = info
            self._btn_panel.setVisible(any(x.get("view") for x in self._infos.values()))
            self._btn_report.setVisible(any(x.get("report") for x in self._infos.values()))

    def _open(self, what: str):
        for i in sorted(self._infos, reverse=True):          # ostatni przyjęty
            target = self._infos[i].get(what)
            if target:
                QDesktopServices.openUrl(QUrl(target) if what == "view" else QUrl.fromLocalFile(target))
                return

    def closeEvent(self, event):
        w = self._worker
        if w is not None and w.isRunning():
            from ui.thread_retire import retire_thread
            retire_thread(w, disconnect=(w.row,))
        super().closeEvent(event)


def load_files(paths, ask_hospital=None) -> list:
    """Pliki wybrane do wysyłki: (ścieżka, paczka albo None, błąd). Plik z ręcznego ``wizyta`` bez ``--placowka``
    nie ma nazwy placówki – ``ask_hospital(nazwy_maszyn)`` pyta raz o wszystkie takie (None = pomiń je)."""
    items = []
    for p in paths:
        try:
            items.append((p, obs.load_file(p), ""))
        except obs.ObsError as e:
            items.append((p, None, str(e)))
    unnamed = [it[1] for it in items if it[1] is not None and not (it[1].get("placowka") or "").strip()]
    if unnamed:
        name = ask_hospital(sorted({x["maszyna"]["host"] for x in unnamed})) if ask_hospital else None
        name = (name or "").strip()
        for i, (p, payload, err) in enumerate(items):
            if payload is not None and not (payload.get("placowka") or "").strip():
                if name:
                    payload["placowka"] = name
                else:
                    items[i] = (p, None, "w pliku brakuje nazwy placówki")
    return items


def send_files_to_panel(parent) -> None:
    """Plik → „Wyślij stan bazy z pliku do panelu AMMS…”: wybór plików, ustawienia panelu (gdy brak), wysyłka."""
    paths, _ = QFileDialog.getOpenFileNames(parent, "Stan bazy z pliku", _start_dir(),
                                            "Stan bazy (*.json);;Wszystkie pliki (*)")
    if not paths:
        return

    def ask(hosts):
        from PyQt6.QtWidgets import QInputDialog
        name, ok = QInputDialog.getText(parent, "Stan bazy z pliku",
                                        "Plik z maszyny %s nie ma nazwy placówki.\n"
                                        "Nazwa placówki (tak zobaczysz ją w panelu):" % ", ".join(hosts))
        return name if ok else None

    items = load_files(paths, ask)
    if not config.load_obs_panel()["url"] and any(it[1] is not None for it in items):
        if PanelSettingsDialog(parent).exec() != QDialog.DialogCode.Accepted or not config.load_obs_panel()["url"]:
            return
    dlg = SendFilesDialog(parent, items)
    dlg.show()
    dlg.start()
