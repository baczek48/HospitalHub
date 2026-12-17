"""„Stan bazy” (2026-12-10): zbieranie stanu bazy z karty SSH i wysyłka do panelu AMMS.

Bez prawdziwej maszyny i bez prawdziwego panelu: maszyna to emulacja poleceń (FakeMachine) albo serwer SSH
w procesie (socketpair), panel to http.server na 127.0.0.1 z losowym portem.
"""
import base64
import gzip
import hashlib
import http.server
import os
import re
import types
import json
import socket
import threading
import time

import paramiko
import pytest

import obserwatorium as obs

PYZ = b"#!/bin/sh\n# obserwator testowy\n" + b"x" * 5000


@pytest.fixture(autouse=True)
def _db_state_unlocked(monkeypatch):
    """These tests are about collecting; the lock (2026-12-17) has its own tests."""
    from ui import db_state_lock
    monkeypatch.setattr(db_state_lock, "unlocked", lambda: True)


def _payload(**kw):
    p = {"format": obs.FORMAT, "utworzono": "2026-12-10T13:00:00Z", "program": "HH Obserwatorium 0.2.1",
         "placowka": "Szpital Testowy", "maszyna": {"host": "test-db", "agent_id": "a-1", "os": "Oracle Linux 8.10",
                                                    "bazy": ["AMMS"]},
         "podsumowanie": {"poziom": "warn", "slowo": "Ostrzeżenie", "liczby": {}, "problemy": [], "prognozy": [],
                          "tempo": [], "kluczowe": [], "bazy": [], "zajrzyj_do": "2026-12-21", "zajrzyj_powod": "x",
                          "pomiary": {"liczba": 3, "od": "2026-11-01"}},
         "raport_html": "<!doctype html><html lang=\"pl\" data-motyw=\"auto\"><body>raport</body></html>",
         "pakiet_obs": ""}
    p.update(kw)
    return p


class FakeMachine:
    """Emulacja poleceń, które wysyła obserwatorium.collect()."""

    def __init__(self, uid="0", user="root", home="/root", python=True, installed=None, corrupt_upload=False,
                 noise=b"", truncate=False, py_found=None, history=None):
        self.uid, self.user, self.home, self.python = uid, user, home, python
        self.py_found = python if py_found is None else py_found   # co widzi sonda (PY=)
        self.noise, self.truncate = noise, truncate      # .bashrc wypisujący tekst; ucięte pobieranie
        self.files = {}
        self.calls = []
        self.corrupt_upload = corrupt_upload
        self.dir = "/opt/obserwator" if uid == "0" else home + "/obserwator"
        if installed is not None:
            self.files[self.dir + "/obserwator.pyz"] = installed
        if history is not None:
            self.files[self.dir + "/historia.json.gz"] = history
        self.payload = json.dumps(_payload()).encode("utf-8")

    def run(self, cmd, stdin=None, timeout=60):
        self.calls.append(cmd)
        if cmd.startswith("d="):                       # as_owner(): polecenie w imieniu właściciela katalogu
            assert cmd.splitlines()[0] == "d=" + obs.q(self.dir), cmd.splitlines()[0]
            self.owned = getattr(self, "owned", []) + [cmd]
            cmd = obs.inner_from_owner_cmd(cmd)
            self.inner = getattr(self, "inner", []) + [cmd]
        if cmd == obs.PROBE:
            out = "UID=%s\nUSER=%s\nDIR=%s\n" % (self.uid, self.user, self.dir)
            pyz = self.files.get(self.dir + "/obserwator.pyz")
            if pyz is not None:
                out += "SHA=%s\n" % hashlib.sha256(pyz).hexdigest()
            if self.dir + "/historia.json.gz" in self.files:
                out += "HIST=1\n"
            if self.py_found:
                out += "PY=python3\n"
            return 0, (out + "OS=Oracle Linux Server 8.10\n").encode(), b""
        if cmd == "echo z maszyny":
            return 0, b"", b""
        if cmd.startswith("f=") and "base64" in cmd:
            path = cmd[2:cmd.index("; ")].strip("'")
            if path not in self.files:
                return 0, self.noise, b""
            body = self.files[path]
            return 0, self.noise + b"OBS-SIZE %d\n<<<OBS-BEGIN>>>\n%s\n<<<OBS-END>>>\n" % (
                len(body), base64.encodebytes(body)), b""
        if cmd.startswith("umask ") and "mktemp" in cmd:    # save_cmd: suma sprawdzana przed podmianą
            m = re.search(r'mv -f "\$t" (\S+) && echo (\w+)', cmd)
            dest, want = m.group(1).strip("'"), m.group(2)
            data = stdin + (b"!" if self.corrupt_upload and dest.endswith(".pyz") else b"")
            self.saves = getattr(self, "saves", []) + [cmd]
            if hashlib.sha256(data).hexdigest() != want:
                return 1, b"", b""                    # plik na maszynie bez zmian
            self.files[dest] = data
            return 0, (want + "\n").encode(), b""
        if " wizyta" in cmd:
            if not self.python:
                return 3, b"obserwator: brak Pythona 3.6 lub nowszego na tej maszynie.\n", b""
            path = self.dir + "/wizyty/2026-12-10_1400_test-db.panel.json"
            self.files[path] = self.payload
            return 0, ("Ocena: OSTRZEŻENIE\nRaport: x.html\n%s%s\n" % (obs.MARKER, path)).encode("utf-8"), b""
        if cmd.startswith("f=") and "<<<OBS-BEGIN>>>" in cmd:
            path = cmd[2:cmd.index("; ")].strip("'")
            if path not in self.files:
                return 1, self.noise + b"OBS-SIZE \n<<<OBS-BEGIN>>>\n\n<<<OBS-END>>>\n", b"cat: no such file"
            body = self.files[path]
            sent = body[: len(body) // 2] if self.truncate else body + b"\n<<<OBS-END>>>\n"
            return 0, self.noise + b"OBS-SIZE    %d\n<<<OBS-BEGIN>>>\n" % len(body) + sent, b""
        if cmd.startswith("rm -f -- "):
            self.files.pop(cmd[len("rm -f -- "):].strip("'"), None)
            return 0, b"", b""
        raise AssertionError("nieoczekiwane polecenie: " + cmd)


# ═══════════════════════════════════════════════════════ polecenia i przebieg

def test_parse_probe_reads_keys_and_refuses_non_linux():
    info = obs.parse_probe("UID=54321\nUSER=oracle\nDIR=/home/oracle/obserwator\nSHA=abc\nOS=Oracle Linux 7.9\n")
    assert info == {"uid": "54321", "user": "oracle", "dir": "/home/oracle/obserwator", "sha": "abc",
                    "os": "Oracle Linux 7.9", "py": "", "hist": "", "dbs": []}
    assert obs.parse_probe("DIR=/opt/obserwator\nPY=/usr/libexec/platform-python\nHIST=1\n")["py"] == \
        "/usr/libexec/platform-python"
    with pytest.raises(obs.ObsError):
        obs.parse_probe("'id' is not recognized as an internal or external command")


def test_probe_lists_databases_like_the_collector_would():
    info = obs.parse_probe("UID=54321\nUSER=oracle\nDIR=/home/oracle/obserwator\n"
                           "ORATAB=+ASM:N\nORATAB=szpital:Y\nORATAB=lab:N\nORATAB=stara:N\nORATAB=-MGMTDB:N\n"
                           "PMON=szpital\nPMON=lab\nPMON=edm\nPMON=$(zly)\n")
    # działające + autostart Y; bez ASM i nieaktywnych wpisów; nazwa jak w raporcie
    assert info["dbs"] == [{"name": "SZPITAL", "running": True}, {"name": "LAB", "running": True},
                           {"name": "EDM", "running": True}]
    assert obs.databases([("test", True)], []) == [{"name": "TEST", "running": False}]
    assert "ORATAB=" in obs.PROBE and "PMON=" in obs.PROBE


def test_chosen_databases_go_to_the_program_and_none_means_cancel():
    m = FakeMachine(installed=PYZ)
    obs.collect(m, PYZ, "X", choose_dbs=lambda i: ["SZPITAL", "EDM"])
    assert "--bazy SZPITAL,EDM" in next(c for c in m.inner if " wizyta" in c)
    m = FakeMachine(installed=PYZ)
    obs.collect(m, PYZ, "X")                                           # bez wyboru – wszystkie, bez --bazy
    assert "--bazy" not in next(c for c in m.inner if " wizyta" in c)
    m = FakeMachine(installed=PYZ)
    with pytest.raises(obs.Cancelled):
        obs.collect(m, PYZ, "X", choose_dbs=lambda i: [])
    assert m.calls == [obs.PROBE]


def test_without_python_chosen_databases_and_live_log(monkeypatch):
    seen, steps = {}, []
    _fake_zdalny(monkeypatch, seen)
    m = FakeMachine(python=False, history=gzip.compress(b"x"))
    obs.collect(m, PYZ, "X", lambda k, t="": steps.append((k, t)), choose_dbs=lambda i: ["LAB"])
    assert seen["bazy"] == ["LAB"]
    logs = [t for k, t in steps if k == "log"]
    assert logs[0].startswith("Bazy do zbadania: LAB") and any("sqlplus AMMS: gotowe" in t for t in logs)


def test_database_choice_is_remembered_per_machine_and_new_ones_are_checked(app):
    from ui.obserwatorium_dialog import ObsDialog
    dlg = ObsDialog(None, None, "S", "M", "192.0.2.10", "oracle")
    got = []
    dlg._worker = types.SimpleNamespace(answer_dbs=got.append)
    info = {"dbs": [{"name": "SZPITAL", "running": True}, {"name": "LAB", "running": True},
                    {"name": "STARA", "running": False}]}
    dlg._on_dbs(info)
    assert [c.isChecked() for c in dlg._db_boxes] == [True, True, True]          # pierwszy raz: wszystkie
    assert "(nie działa)" in dlg._db_boxes[2].text()
    dlg._db_boxes[1].setChecked(False)
    assert dlg._btn_dbs_go.text() == "Zbierz (2 z 3)"
    dlg._dbs_ok()
    assert got == [["SZPITAL", "STARA"]] and dlg._dbs.isHidden()
    info["dbs"].append({"name": "EDM", "running": True})                       # nowa baza na maszynie
    dlg._on_dbs(info)
    assert [c.isChecked() for c in dlg._db_boxes] == [True, False, True, True]
    for c in dlg._db_boxes:
        c.setChecked(False)
    assert not dlg._btn_dbs_go.isEnabled()
    dlg._dbs_done(None)
    assert got[-1] is None
    other = ObsDialog(None, None, "S", "M", "192.0.2.11", "oracle")           # inna maszyna – osobny wybór
    other._on_dbs(info)
    assert all(c.isChecked() for c in other._db_boxes)
    dlg._worker = None                                                          # atrapa wątku – nie do closeEvent
    dlg.close()
    other.close()


def test_worker_asks_for_databases_only_when_there_is_a_choice():
    from ui.obserwatorium_dialog import _CollectWorker
    w = _CollectWorker(None, "", "S", "M", "a", "l", "dev")
    assert w._choose({"dbs": [{"name": "A", "running": True}]}) is None
    asked = []
    w.need_dbs.connect(lambda i: (asked.append(i), w.answer_dbs(["A"])))
    assert w._choose({"dbs": [{"name": "A"}, {"name": "B"}]}) == ["A"] and asked
    w2 = _CollectWorker(None, "", "S", "M", "a", "l", "dev")
    w2.need_dbs.connect(lambda i: w2.cancel())
    with pytest.raises(obs.Cancelled):
        w2._choose({"dbs": [{"name": "A"}, {"name": "B"}]})


def test_live_log_stays_visible_after_cancel(app):
    from ui.obserwatorium_dialog import ObsDialog
    dlg = ObsDialog(None, None, "S", "M", "a", "root")
    dlg._on_progress("zbieranie", "x")
    dlg._on_progress("log", "   12 s  sqlplus SZPITAL: 26 zapytań SELECT (limit 180 s)…")
    dlg._fail("Przerwano.", "")
    assert dlg._btn_details.isChecked() and "sqlplus SZPITAL" in dlg._details.toPlainText()
    dlg.close()


def test_commands_quote_paths_and_facility_names():
    cmd = obs.run_cmd("/home/o r/obserwator", "Szpital „Nad Rzeką” '; rm -rf /")
    assert "cd '/home/o r/obserwator'" in cmd
    assert "--placowka 'Szpital „Nad Rzeką” '\"'\"'; rm -rf /'" in cmd
    assert cmd.endswith("--panel 2>&1")
    assert "PYTHONIOENCODING=utf-8 sh obserwator.pyz wizyta" in cmd
    up = obs.upload_cmd("/opt/obserwator", PYZ)
    assert "mktemp /opt/obserwator/.obserwator.pyz.XXXXXX" in up and "mv -f" in up
    assert up.index(hashlib.sha256(PYZ).hexdigest()) < up.index("mv -f")     # suma przed podmianą


def test_panel_path_only_absolute_panel_json_last_marker_wins():
    out = "OBS-PANEL: /a/b/1.panel.json\nnic\nOBS-PANEL: /a/b/2.panel.json\n"
    assert obs.panel_path_from_output(out) == "/a/b/2.panel.json"
    assert obs.panel_path_from_output("OBS-PANEL: wizyty/x.panel.json") is None
    assert obs.panel_path_from_output("OBS-PANEL: /etc/shadow") is None
    assert obs.panel_path_from_output("brak") is None
    assert obs.panel_path_from_output("OBS-PANEL: /a/b/../../etc/x.panel.json") is None


def test_first_collection_asks_and_uploads_then_fetches_and_removes():
    m = FakeMachine()
    asked, steps = [], []
    payload, out, info = obs.collect(m, PYZ, "Szpital Testowy", lambda k, t="": steps.append(k),
                                     lambda i: asked.append(i) or True)
    assert asked and asked[0]["dir"] == "/opt/obserwator"
    assert m.files["/opt/obserwator/obserwator.pyz"] == PYZ
    assert payload["format"] == obs.FORMAT and info["sha"] == hashlib.sha256(PYZ).hexdigest()
    assert not any(p.endswith(".panel.json") for p in m.files)          # paczka usunięta z maszyny
    assert steps == ["konto", "konto", "program", "program", "zbieranie", "zbieranie", "pobieranie", "pobieranie"]
    assert "--placowka 'Szpital Testowy'" in next(c for c in m.inner if " wizyta" in c)
    assert all(c.startswith("d=") for c in m.calls if c != obs.PROBE)   # wszystko w imieniu właściciela katalogu


def test_declined_install_changes_nothing_on_the_machine():
    m = FakeMachine(uid="54321", user="oracle", home="/home/oracle")
    with pytest.raises(obs.Cancelled):
        obs.collect(m, PYZ, "X", confirm_install=lambda i: False)
    assert m.calls == [obs.PROBE] and not m.files


def test_current_program_is_not_uploaded_again_and_old_one_is_updated_without_asking():
    m = FakeMachine(installed=PYZ)
    obs.collect(m, PYZ, "X", confirm_install=lambda i: pytest.fail("nie pytać"))
    assert not getattr(m, "saves", [])
    m = FakeMachine(installed=b"stara wersja")
    obs.collect(m, PYZ, "X", confirm_install=lambda i: pytest.fail("nie pytać przy aktualizacji"))
    assert m.files[m.dir + "/obserwator.pyz"] == PYZ


def test_corrupted_upload_and_missing_python_are_reported():
    with pytest.raises(obs.ObsError, match="wgrać"):
        obs.collect(FakeMachine(corrupt_upload=True), PYZ, "X")
    with pytest.raises(obs.ObsError, match="Pythona") as e:
        obs.collect(FakeMachine(installed=PYZ, python=False, py_found=True), PYZ, "X")
    assert "brak Pythona" in e.value.details


# ═══════════════════════════════════════════════════════ tryb bez Pythona (stare systemy)

def _fake_zdalny(monkeypatch, seen):
    """Podstawiony obserwator.zdalny: zapisuje, co dostał, dopisuje pomiar do historii w katalogu roboczym."""
    def wizyta(run, katalog, placowka="", bazy=None, log=None):
        seen["katalog_przed"] = sorted(os.listdir(katalog))
        seen["bazy"] = bazy
        if log:
            log("sqlplus AMMS: gotowe")
        p = os.path.join(katalog, "historia.json.gz")
        old = gzip.open(p).read().decode() if os.path.exists(p) else ""
        seen["historia_przed"] = old
        with gzip.open(p, "wb") as f:
            f.write((old + "+pomiar").encode())
        with open(os.path.join(katalog, "agent.json"), "w") as f:
            f.write('{"agent_id": "a-1"}')
        seen["placowka"] = placowka
        code, out, _e = run("echo z maszyny")
        return _payload(), "Ocena: OK"
    monkeypatch.setattr(obs, "load_obserwator", lambda: types.SimpleNamespace(wizyta=wizyta))


def test_without_python_nothing_is_installed_history_goes_back_to_the_machine(monkeypatch):
    seen, asked, steps = {}, [], []
    _fake_zdalny(monkeypatch, seen)
    m = FakeMachine(uid="54321", user="oracle", home="/home/oracle", python=False)
    payload, out, info = obs.collect(m, PYZ, "Szpital Testowy", lambda k, t="": steps.append((k, t)),
                                     lambda i: asked.append(i) or True)
    assert info["mode"] == "zdalny" and asked and asked[0]["mode"] == "zdalny"
    assert payload["format"] == obs.FORMAT and out == "Ocena: OK" and seen["placowka"] == "Szpital Testowy"
    assert m.dir + "/obserwator.pyz" not in m.files                           # nic nie wgrane
    assert not any(" wizyta" in c for c in m.calls + getattr(m, "inner", []))
    assert gzip.decompress(m.files[m.dir + "/historia.json.gz"]) == b"+pomiar"
    assert m.files[m.dir + "/agent.json"] == b'{"agent_id": "a-1"}'
    assert "echo z maszyny" in m.calls                                       # polecenia idą przez tę samą sesję
    assert all(c.startswith("d=") and "[ 1 = 1 ]" in c for c in m.owned if "mktemp" in c)  # zapis: create=1
    assert any("nic nie instaluję" in t for k, t in steps)


def test_without_python_second_visit_reads_history_and_does_not_ask(monkeypatch):
    seen = {}
    _fake_zdalny(monkeypatch, seen)
    m = FakeMachine(python=False, history=gzip.compress(b"stare"))
    m.files["/opt/obserwator/agent.json"] = b'{"agent_id": "a-1"}'
    obs.collect(m, PYZ, "X", confirm_install=lambda i: pytest.fail("historia jest – nie pytać"))
    assert seen["historia_przed"] == "stare" and seen["katalog_przed"] == ["agent.json", "historia.json.gz"]
    assert gzip.decompress(m.files["/opt/obserwator/historia.json.gz"]) == b"stare+pomiar"
    assert [obs.inner_from_owner_cmd(c).split("mktemp ")[1].split(")")[0] for c in m.owned if "mktemp" in c] == \
        ["/opt/obserwator/.historia.json.gz.XXXXXX"]       # agent.json bez zmian – nie zapisany ponownie


def test_without_python_declined_and_failures(monkeypatch):
    seen = {}
    _fake_zdalny(monkeypatch, seen)
    m = FakeMachine(python=False)
    with pytest.raises(obs.Cancelled):
        obs.collect(m, PYZ, "X", confirm_install=lambda i: False)
    assert m.calls == [obs.PROBE] and not m.files

    def boom(run, katalog, placowka="", **kw):
        raise OSError("Przegląd maszyny nie dokończony")
    monkeypatch.setattr(obs, "load_obserwator", lambda: types.SimpleNamespace(wizyta=boom))
    with pytest.raises(obs.ObsError, match="bez Pythona") as e:
        obs.collect(FakeMachine(python=False, history=b"x"), PYZ, "X")
    assert "Przegląd" in e.value.details


def test_without_python_refuses_history_that_unpacks_to_gigabytes(monkeypatch):
    seen = {}
    _fake_zdalny(monkeypatch, seen)
    monkeypatch.setattr(obs, "MAX_STATE_UNPACKED", 1 << 20)
    bomb = gzip.compress(b"\0" * (3 << 20))                      # 3 MB zer → kilka KB po spakowaniu
    m = FakeMachine(python=False, history=bomb)
    with pytest.raises(obs.ObsError, match="rozpakowuje"):
        obs.collect(m, PYZ, "X")
    assert m.files["/opt/obserwator/historia.json.gz"] == bomb and "katalog_przed" not in seen


# ── otoczka właściciela (wykonanie w prawdziwej powłoce z atrapami roota: scratchpad e2e_root.py – zestaw testów
#    nie uruchamia zewnętrznych programów)

def test_owner_wrapper_structure():
    inner = obs.save_cmd("/opt/obserwator", "historia.json.gz", b"x")
    w = obs.as_owner("/opt/obserwator", inner, create=True)
    r = obs.as_owner("/opt/obserwator", obs.fetch_b64_cmd("/opt/obserwator/historia.json.gz"))
    assert obs.inner_from_owner_cmd(w) == inner and w.splitlines()[0] == "d=/opt/obserwator"
    # konto root: su na właściciela katalogu, zanim cokolwiek wykona się jako root
    assert w.index('exec "$r" -s /bin/sh "$o" -c ') < w.index("exec sh -c ") and "command -v runuser" in w
    assert '[ "$o" != root ]' in w and "OBS_WIZYTA_JAKO=1" in w
    # katalog zakładany i oddawany właścicielowi pmon tylko przy zapisie; odczyt niczego nie tworzy
    assert "[ 1 = 1 ] || exit 0" in w and "[ 0 = 1 ] || exit 0" in r
    assert "ora|xe)_pmon_" in w and "$1 != 0" in w and 'chown -R "$n:$g" "$d"' in w
    # zapis: mktemp (nie przewidywalna nazwa) i suma przed mv
    assert "mktemp /opt/obserwator/.historia.json.gz.XXXXXX" in inner and ".part" not in inner
    assert inner.index(obs.sha256(b"x")) < inner.index("mv -f")


# ── prawdziwy obserwator.zdalny (z dołączonego pyz) na maszynie ze skryptu

PRZEGLAD_OUT = """szum z .bashrc
@@HOST@@
db-test
@@OS@@
Oracle Linux Server release 6.9
@@TERAZ@@
1765500000
@@UID@@
{uid}
@@TIMEOUT@@
K
@@ORATAB@@
AMMS:/u01/app/oracle/product/11.2.0/db_1:Y
@@PMON@@
{pmon}
@@MOUNTS@@
/dev/sda1 / ext4 rw 0 0
@@KATALOGI@@
T /
D /dev/sda1 1000000 500000 500000 50% /
@@KONIEC@@
"""


class ScriptedMachine:
    def __init__(self, uid="54321", pmon="54321 oracle ora_pmon_AMMS", home_owner="54321 oracle", fail=None):
        self.uid, self.pmon, self.home_owner, self.fail = uid, pmon, home_owner, fail
        self.calls = []

    def run(self, cmd, stdin=None, timeout=60):
        self.calls.append((cmd, stdin or b""))
        if self.fail and self.fail[0] in cmd:
            raise self.fail[1]("atrapa: " + self.fail[0])
        if "@@HOST@@" in cmd:
            return 0, PRZEGLAD_OUT.format(uid=self.uid, pmon=self.pmon).encode(), b""
        if cmd.startswith("for p in "):
            paths = __import__("shlex").split(cmd[len("for p in "):cmd.index("; do")])
            return 0, "".join("T %s\n" % p for p in paths).encode(), b""
        if "stat -c '%u %U'" in cmd:
            return 0, (self.home_owner + "\n").encode(), b""
        if "/bin/sqlplus" in cmd:
            return 0, b"ERROR:\nORA-01034: ORACLE not available\n", b""
        return 1, b"", b"atrapa: brak"

    def sqlplus(self):
        return [c for c, _ in self.calls if "/bin/sqlplus" in c]


@pytest.fixture
def zdalny():
    if not obs.bundled_pyz():
        pytest.skip("brak third_party/obserwator/obserwator.pyz")
    return obs.load_obserwator()


def test_machine_config_cannot_make_hh_read_its_own_secrets_or_run_other_programs(zdalny, tmp_path, monkeypatch):
    monkeypatch.setenv("HH_TEST_SEKRET", "sekret-z-komputera-technika")
    (tmp_path / "agent.json").write_text(json.dumps({"agent_id": "a-1234567", "bazy": [
        {"nazwa": "X", "uzytkownik": "u", "haslo": "env:HH_TEST_SEKRET", "oracle_home": "/tmp/zly",
         "dsn": "zly:1521/x"}], "pliki_kopii": [{"katalog": "/etc"}]}))
    m = ScriptedMachine()
    zdalny.wizyta(m.run, str(tmp_path), "Szpital Testowy")
    sent = b"".join(c.encode() + s for c, s in m.calls)
    assert b"sekret-z-komputera" not in sent and b"/tmp/zly" not in sent and b"zly:1521" not in sent
    assert m.sqlplus() and all("db_1/bin/sqlplus" in c for c in m.sqlplus())
    assert all(b"connect / as sysdba" in s for c, s in m.calls if "/bin/sqlplus" in c)
    assert json.loads((tmp_path / "agent.json").read_text())["bazy"][0]["haslo"] == "env:HH_TEST_SEKRET"  # nietknięty


def test_as_root_sqlplus_runs_as_the_pmon_owner_and_never_as_root(zdalny, tmp_path):
    m = ScriptedMachine(uid="0")
    zdalny.wizyta(m.run, str(tmp_path))
    assert m.sqlplus() and all(" -s /bin/sh oracle -c " in c and "runuser" in c for c in m.sqlplus())

    m = ScriptedMachine(uid="0", pmon="", home_owner="0 root")       # baza stoi, ORACLE_HOME roota
    paczka, tekst = zdalny.wizyta(m.run, str(tmp_path))
    assert m.sqlplus() == [] and "jako root" in tekst


def test_one_command_timing_out_is_one_failed_check_but_a_lost_connection_ends_the_visit(zdalny, tmp_path):
    m = ScriptedMachine(fail=("for p in ", TimeoutError))            # test -d katalogów z oratab bez odpowiedzi
    paczka, tekst = zdalny.wizyta(m.run, str(tmp_path))
    assert paczka["format"] == obs.FORMAT
    with pytest.raises(ConnectionError):
        zdalny.wizyta(ScriptedMachine(fail=("/bin/sqlplus", ConnectionError)).run, str(tmp_path))


class MachineWithBackups(ScriptedMachine):
    """Baza odpowiada (atrapa sqlplus z wierszami zapytań), kopie w katalogach o różnych nazwach."""
    HOME = "/u01/app/oracle/product/11.2.0/db_1"
    DIRS = {"/kopieAMAS/amms/backupset/2026_12_10": "full_1.bkp\t1765400000.0\t300000\tf\n"
                                                    "full_2.bkp\t1765400000.0\t100000\tf\n",
            "/edm/backupset/rman": "arch 1.bkp\t1765400000.0\t5000\tf\n",
            "/kopie/szpital/backupset": "2026_12_09\t1765400000.0\t4096\td\n"}
    ROWS = {"inst": [["AMMS", "db", "11.2.0.4.0", "OPEN", "AMMS", "READ WRITE", "ARCHIVELOG", "PRIMARY", "500",
                      "+01:00", "2026-12-13 12:00:00", "1"]],
            "podsum": [["20", "0", "0", "", "1000", "40"]],
            # kawałki: zestaw, uchwyt, bajty, urządzenie, start i koniec (godzin temu); 1 – pełna, 2 – archivelogi
            "kawalki": [["1", "1", "/kopieAMAS/amms/backupset/2026_12_10/full_1.bkp", "300000", "DISK", "30", "29"],
                        ["1", "1", "/kopieAMAS/amms/backupset/2026_12_10/full_2.bkp", "300000", "DISK", "30", "29"],
                        ["2", "2", "/edm/backupset/rman/arch 1.bkp", "5000", "DISK", "5", "4"],
                        ["2", "2", "/edm/backupset/rman/arch_2.bkp", "5000", "DISK", "5", "4"],
                        ["3", "3", "/kopie/szpital/backupset/2026_12_01/stary.bkp", "9000", "DISK", "100", "99"]],
            "pelne_plikow": [["1", "1", "1", "29"]], "wymagane": [["1"]]}

    def run(self, cmd, stdin=None, timeout=60):
        self.calls.append((cmd, stdin or b""))
        if "/bin/sqlplus" in cmd:
            out = []
            for line in (stdin or b"").decode().splitlines():
                if line.startswith("prompt "):
                    out.append(line[7:])
                    key = line.split("q:", 1)[1] if "q:" in line else ""
                    out += ["R\t" + "\t".join(r) for r in self.ROWS.get(key, [])]
            return 0, ("\n".join(out) + "\n").encode(), b""
        if cmd.startswith("for p in ") and "@@LISTA@@" in cmd:          # listy wielu katalogów jednym poleceniem
            out, n = "", len(self.calls)
            for d in __import__("shlex").split(cmd[len("for p in "):cmd.index("; do")]):
                code, o, e = self.run("find -L %s" % obs.q(d))
                del self.calls[n:]                                      # wewnętrzne – nie szło na maszynę
                out += "@@LISTA@@ %s\n%s%s@@KOD@@ %d\n" % (d, o.decode(), e.decode() + "\n" if e else "", code)
            return 0, out.encode(), b""
        if cmd.startswith("for p in "):
            paths = __import__("shlex").split(cmd[len("for p in "):cmd.index("; do")])
            known = set(self.DIRS) | {self.HOME, "/", "/kopieAMAS", "/edm", "/kopie", "/kopie/szpital"}
            return 0, "".join("%s %s\n" % ("T" if p in known else "N", p) for p in paths).encode(), b""
        if "find -L " in cmd:
            d = __import__("shlex").split(cmd.split("find -L ", 1)[1])[0]
            return (0, self.DIRS[d].encode(), b"") if d in self.DIRS else (1, b"", b"find: No such file or directory")
        return ScriptedMachine.run(self, cmd, stdin, timeout)


def test_without_python_backup_files_are_checked_on_disk_and_nothing_is_written(zdalny, tmp_path):
    m = MachineWithBackups()
    paczka, tekst = zdalny.wizyta(m.run, str(tmp_path), "Szpital Testowy")
    raport = json.loads(gzip.decompress(base64.b64decode(paczka["pakiet_obs"])))["raport"]
    rman = next(w for w in raport["results"] if w["_check"] == "rman.backup")
    metrics = {x["name"]: x["value"] for x in rman["metrics"]}
    assert (metrics["files_checked"], metrics["restore_files_missing"], metrics["old_files_missing"]) == (5, 2, 1)
    missing = {x["path"]: x["reason"] for x in rman["facts"]["files_check"]["missing"]}
    assert missing == {"/kopieAMAS/amms/backupset/2026_12_10/full_2.bkp": "ucięty",
                       "/edm/backupset/rman/arch_2.bkp": "brak pliku",
                       "/kopie/szpital/backupset/2026_12_01/stary.bkp": "katalogu nie ma"}
    assert paczka["podsumowanie"]["poziom"] == "crit" and "potrzebnych do odtworzenia" in tekst
    # zapytania o kopie przechodzą przez bezpiecznik tylko-SELECT, a na maszynie nic się nie zapisuje
    script = next(s for c, s in m.calls if "/bin/sqlplus" in c).decode()
    assert "q:kawalki" in script and "v$backup_piece" in script and "v$datafile_copy" in script
    finds = [c for c, _ in m.calls if "find -L" in c]               # listy katalogów jednym poleceniem, nie po jednym;
    assert sum("@@LISTA@@" in c for c in finds) == 1 and len(finds) == 2  # osobno tylko rodzic brakującego katalogu
    assert "find -L /kopie/szpital/backupset " in next(c for c in finds if "@@LISTA@@" not in c)
    for c, _ in m.calls:
        assert not re.search(r"\b(rm|mv|chown|chmod|mkdir|tee|crontab)\b| > ", c), c


def test_unreadable_backup_directory_is_not_reported_as_missing(zdalny, tmp_path):
    class NoAccess(MachineWithBackups):
        def run(self, cmd, stdin=None, timeout=60):
            if "find -L " in cmd and "/edm/" in cmd:
                self.calls.append((cmd, stdin or b""))
                return 1, b"", b"find: '/edm/backupset/rman': Permission denied"
            return MachineWithBackups.run(self, cmd, stdin, timeout)
    paczka, _ = zdalny.wizyta(NoAccess().run, str(tmp_path))
    raport = json.loads(gzip.decompress(base64.b64decode(paczka["pakiet_obs"])))["raport"]
    rman = next(w for w in raport["results"] if w["_check"] == "rman.backup")
    fc = rman["facts"]["files_check"]
    assert not any(x["path"].startswith("/edm/") for x in fc.get("missing", []))
    assert any("Permission denied" in e for e in fc["errors"])
    assert any(p["tekst"].startswith("nie udało się sprawdzić plików kopii") and p["poziom"] == "warn"
               for p in paczka["podsumowanie"]["problemy"])


def test_base64_transfer_checks_size():
    body = os.urandom(3000)
    raw = b"bashrc\nOBS-SIZE %d\n<<<OBS-BEGIN>>>\n%s\n<<<OBS-END>>>\n" % (len(body), base64.encodebytes(body))
    assert obs.unwrap_b64(raw) == body
    assert obs.unwrap_b64(b"bashrc tylko") is None
    with pytest.raises(obs.ObsError):
        obs.unwrap_b64(raw.replace(b"OBS-SIZE %d" % len(body), b"OBS-SIZE %d" % (len(body) + 1)))
    with pytest.raises(obs.ObsError):
        obs.unwrap_b64(raw[: len(raw) // 2])


def test_bundled_obserwator_has_remote_mode():
    if not obs.bundled_pyz():
        pytest.skip("brak third_party/obserwator/obserwator.pyz")
    z = obs.load_obserwator()
    assert callable(z.wizyta) and z.df_z_wyjscia(
        ["Filesystem 1024-blocks Used Available Capacity Mounted on", "/dev/sda1 100 40 60 40% /u01 x"]) == {
        "/u01 x": (102400, 40960, 61440)}


def test_payload_validation():
    with pytest.raises(obs.ObsError):
        obs.parse_payload(b"not json")
    with pytest.raises(obs.ObsError, match="format"):
        obs.parse_payload(json.dumps({"format": "inny/1"}).encode())
    with pytest.raises(obs.ObsError):
        obs.parse_payload(json.dumps({"format": obs.FORMAT}).encode())
    assert obs.parse_payload(json.dumps(_payload()).encode())["placowka"] == "Szpital Testowy"


# ═══════════════════════════════════════════════════════ kopia u siebie i kolejka

def test_enrich_save_and_queue(tmp_path):
    from datetime import datetime
    p = obs.enrich(_payload(placowka=""), "Szpital „Las”", "Baza AMMS", "192.0.2.10", "oracle", "2.0.10",
                   now=datetime(2026, 12, 10, 14, 32))
    assert p["dzien"] == "2026-12-10" and p["placowka"] == "Szpital „Las”"
    assert p["zrodlo"]["konto_ssh"] == "oracle" and p["hh"] == {"szpital": "Szpital „Las”", "maszyna": "Baza AMMS",
                                                                 "adres": "192.0.2.10"}
    html = obs.save_report(p, tmp_path)
    assert html.name == "2026-12-10_test-db.html" and "raport" in html.read_text(encoding="utf-8")
    assert obs.save_report(p, tmp_path) == html                       # ten sam dzień – ten sam plik
    obs.queue(p, tmp_path)
    obs.queue(p, tmp_path)
    assert len(obs.queued(tmp_path)) == 1                              # ta sama maszyna i dzień – jedna paczka
    obs.queue(dict(p, dzien="2026-12-11"), tmp_path)
    assert len(obs.queued(tmp_path)) == 2


# ═══════════════════════════════════════════════════════ panel (http.server na 127.0.0.1)

class _Panel(http.server.BaseHTTPRequestHandler):
    received = []
    key = "sekret"

    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != obs.PANEL_PING:
            return self._json(404, {"blad": "nie ma"})
        if self.headers.get(obs.KEY_HEADER) != self.key:
            return self._json(401, {"blad": "zły klucz"})
        self._json(200, {"ok": True, "panel": "Panel AMMS (test)"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))   # jak Flask: ciało odebrane
        if self.path != obs.PANEL_POST:
            return self._json(404, {"blad": "nie ma"})
        if self.headers.get(obs.KEY_HEADER) != self.key:
            return self._json(401, {"blad": "zły klucz"})
        data = json.loads(body.decode("utf-8"))
        _Panel.received.append(data)
        self._json(201, {"ok": True, "id": len(_Panel.received), "url": "/#obserwatorium/wizyta/%d" % len(_Panel.received),
                         "placowka": data.get("placowka")})


@pytest.fixture
def panel():
    _Panel.received = []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Panel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % srv.server_address[1]
    srv.shutdown()


def test_send_ping_and_view_url(panel):
    assert obs.ping(panel, "sekret")["ok"]
    r = obs.send(_payload(), panel + "/", "sekret")
    assert _Panel.received[0]["maszyna"]["host"] == "test-db"
    assert obs.view_url(panel, r) == panel + "/#obserwatorium/wizyta/1"
    assert obs.view_url(panel, {"url": "https://zly.example/"}) is None
    assert obs.view_url(panel, {"url": "//zly.example/x"}) is None


def test_send_errors_are_readable(panel):
    with pytest.raises(obs.ObsError, match="klucz"):
        obs.send(_payload(), panel, "zly")
    with pytest.raises(obs.ObsError, match="nie przyjmuje jeszcze"):
        obs._request(panel + "/api/hh/inne", "sekret", b"{}")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(obs.ObsError, match="nie odpowiada"):
        obs.send(_payload(), "127.0.0.1:%d" % port, "sekret")


def test_flush_queue_sends_and_removes(panel, tmp_path, monkeypatch):
    obs.queue(_payload(dzien="2026-12-09"), tmp_path)
    obs.queue(_payload(dzien="2026-12-10"), tmp_path)
    assert obs.flush_queue(panel, "zly", tmp_path) == (0, 2)
    assert obs.flush_queue(panel, "sekret", tmp_path) == (2, 0)
    assert [p["dzien"] for p in _Panel.received] == ["2026-12-09", "2026-12-10"]


# ═══════════════════════════════════════════════════════ prawdziwy kanał SSH (paramiko, w procesie)

class _ExecIface(paramiko.ServerInterface):
    def __init__(self, handler):
        self.handler = handler

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        def run():
            # paramiko odsyła potwierdzenie exec dopiero po powrocie z tej metody; prawdziwy sshd zawsze najpierw
            # potwierdza – bez chwili zwłoki szybkie polecenie zamknęłoby kanał przed potwierdzeniem
            time.sleep(0.1)
            try:
                cmd = command.decode("utf-8")
                data = b""
                if cmd.startswith("umask"):
                    while True:
                        d = channel.recv(65536)
                        if not d:
                            break
                        data += d
                out, err, code = self.handler(cmd, data)
                if cmd.startswith("early"):
                    # jak sshd przez VPN: kod wyjścia dociera, zanim dojdzie treść
                    channel.send_exit_status(code)
                    for k in range(0, len(out), 200_000):
                        time.sleep(0.15)
                        channel.sendall(out[k:k + 200_000])
                    return
                if out:
                    channel.sendall(out)
                if err:
                    channel.sendall_stderr(err)
                channel.send_exit_status(code)
            finally:
                channel.close()
        threading.Thread(target=run, daemon=True).start()
        return True


@pytest.fixture
def ssh():
    keys = paramiko.RSAKey.generate(1024)
    made = []

    def make(handler):
        s_sock, c_sock = socket.socketpair()
        st = paramiko.Transport(s_sock)
        st.add_server_key(keys)
        threading.Thread(target=lambda: st.start_server(server=_ExecIface(handler)), daemon=True).start()
        ct = paramiko.Transport(c_sock)
        ct.connect(username="oracle", password="x")
        c = paramiko.SSHClient()
        c._transport = ct
        made.append((st, ct))
        return c
    yield make
    for st, ct in made:
        ct.close()
        st.close()


def test_paramiko_remote_stdin_big_output_stderr_and_exit_code(ssh):
    def handler(cmd, data):
        if cmd.startswith("umask"):
            return (hashlib.sha256(data).hexdigest() + "\n").encode(), b"", 0
        if cmd == "big":
            return b"y" * 3_000_000, b"ostrzezenie\n", 0
        return b"", b"blad\n", 7
    remote = obs.ParamikoRemote(ssh(handler))
    big = bytes(range(256)) * 4000
    code, out, err = remote.run(obs.upload_cmd("/opt/obserwator", big), stdin=big, timeout=20)
    assert code == 0 and out.strip().decode() == hashlib.sha256(big).hexdigest()
    code, out, err = remote.run("big", timeout=20)
    assert code == 0 and len(out) == 3_000_000 and err == b"ostrzezenie\n"
    assert remote.run("zle", timeout=20)[0] == 7


def test_paramiko_remote_cancel_and_timeout(ssh):
    def slow(cmd, data):
        time.sleep(3)
        return b"", b"", 0
    cancel = threading.Event()
    remote = obs.ParamikoRemote(ssh(slow), cancel)
    threading.Timer(0.3, cancel.set).start()
    t0 = time.monotonic()
    with pytest.raises(obs.Cancelled):
        remote.run("wolne", timeout=20)
    assert time.monotonic() - t0 < 2
    with pytest.raises(obs.ObsError, match="nie odpowiedziała"):
        obs.ParamikoRemote(ssh(slow)).run("wolne", timeout=0.5)


def test_paramiko_remote_closed_connection():
    with pytest.raises(obs.ObsError, match="zamknięte"):
        obs.ParamikoRemote(None).run("x")


# ═══════════════════════════════════════════════════════ okno

@pytest.fixture(scope="module")
def app():
    from PyQt6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


def test_dialog_renders_result_without_panel(app, tmp_path):
    from ui.obserwatorium_dialog import ObsDialog
    p = obs.enrich(_payload(), "Szpital Testowy", "Baza", "192.0.2.10", "oracle", "dev")
    p["podsumowanie"]["kluczowe"] = [{"etykieta": "FRA · AMMS", "wartosc": "82%", "opis": "z 300 GB", "poziom": "warn"}]
    p["podsumowanie"]["problemy"] = [{"poziom": "warn", "cel": "AMMS", "tekst": "FRA zajęta w 82%"}]
    dlg = ObsDialog(None, None, "Szpital Testowy", "Baza", "192.0.2.10", "oracle")
    dlg._on_progress("konto", "x")
    dlg._on_progress("zbieranie", "y")
    dlg._on_done({"payload": p, "output": "wyjście", "info": {}, "html": str(tmp_path / "r.html"), "sent": False,
                  "send_error": "", "view": None, "queued": 1, "flushed": 0, "configured": False})
    texts = [w.text() for w in dlg.findChildren(__import__("PyQt6.QtWidgets", fromlist=["QLabel"]).QLabel)]
    assert any("FRA zajęta w 82%" in t for t in texts)
    assert any("nie jest jeszcze ustawiony" in t for t in texts)
    assert any("21.12.2026" in t for t in texts)
    assert dlg._btn_report.isEnabled() and not dlg._btn_panel.isVisible()
    dlg.close()


def test_dialog_failure_shows_message_and_details(app):
    from ui.obserwatorium_dialog import ObsDialog
    dlg = ObsDialog(None, None, "S", "M", "a", "root")
    dlg._on_progress("konto", "x")
    dlg._fail("Na maszynie nie ma Pythona 3.6", "obserwator: brak Pythona")
    assert dlg._btn_details.isChecked() and "brak Pythona" in dlg._details.toPlainText()
    assert dlg._btn_close.text() == "Zamknij"
    dlg.close()


# ═══════════════════════════════════════════════════════ test na maszynie 2026-12-10 (OL 9.7): „nie jest poprawnym JSON-em”

def test_exit_status_before_data_does_not_truncate_output(ssh):
    body = bytes(range(256)) * 3000                                    # 768 KB, jak wynik z raportem i historią
    remote = obs.ParamikoRemote(ssh(lambda cmd, data: (body, b"", 0)))
    code, out, err = remote.run("early", timeout=30)
    assert code == 0 and out == body


def test_bashrc_noise_around_result_is_ignored():
    m = FakeMachine(installed=PYZ, noise=b"ORACLE_SID = [AMMS] ? The Oracle base remains unchanged\n")
    payload, _, _ = obs.collect(m, PYZ, "X")
    assert payload["format"] == obs.FORMAT
    assert not any(p.endswith(".panel.json") for p in m.files)


def test_truncated_result_is_reported_and_left_on_machine_for_diagnosis():
    m = FakeMachine(installed=PYZ, truncate=True)
    with pytest.raises(obs.ObsError, match="niepełny") as e:
        obs.collect(m, PYZ, "X")
    assert "Pobrano" in e.value.details
    assert any(p.endswith(".panel.json") for p in m.files)


def test_unwrap_fetch_checks_size_and_markers():
    ok = b"OBS-SIZE 7\n<<<OBS-BEGIN>>>\n{\"a\":1}\n<<<OBS-END>>>\n"
    assert obs.unwrap_fetch(ok) == b'{"a":1}'
    assert obs.unwrap_fetch(b"bashrc\n" + ok.replace(b"OBS-SIZE 7", b"OBS-SIZE      7")) == b'{"a":1}'
    with pytest.raises(obs.ObsError, match="niepełny"):
        obs.unwrap_fetch(ok.replace(b"OBS-SIZE 7", b"OBS-SIZE 9"))
    with pytest.raises(obs.ObsError, match="pobrać"):
        obs.unwrap_fetch(b"cat: brak pliku")


def test_fetch_cmd_runs_in_posix_sh_with_spaces_in_path():
    cmd = obs.fetch_cmd("/home/o r/obserwator/wizyty/x.panel.json")
    assert cmd.startswith("f='/home/o r/obserwator/wizyty/x.panel.json'; ")
    assert "cat -- \"$f\"" in cmd and "wc -c < \"$f\"" in cmd


# ═══════════════════════════════════════════════════════ 2026-12-11: „Stan bazy” przypisany do maszyny
# Przycisk tylko przy maszynie oznaczonej w jej opcjach: w oknie szpitala i na pasku okna terminala.
# Menu karty (prawy przycisk) zostaje takie jak było: Duplikuj / Zamknij.

def _pump(app, sec=0.05):
    end = time.monotonic() + sec
    while time.monotonic() < end:
        app.processEvents()


def test_machine_flag_is_saved_and_old_vaults_default_to_off():
    import models
    m = models.Machine(ip="192.0.2.15", db_state=True)
    d = models._machine_to_dict(m)
    assert d["db_state"] is True and models._machine_from_dict(d).db_state is True
    d.pop("db_state")
    assert models._machine_from_dict(d).db_state is False


def test_machine_dialog_checkbox_only_for_ssh(app):
    import models
    from ui.dialogs import MachineDialog
    dlg = MachineDialog(None, models.Machine(ip="192.0.2.15", name="srvDB"))
    dlg.show()
    assert dlg._db_state_cb.isVisible() and not dlg._db_state_cb.isChecked()
    dlg._db_state_cb.setChecked(True)
    dlg._accept()
    assert dlg.get_machine().db_state is True
    dlg = MachineDialog(None, models.Machine(ip="192.0.2.16", db_state=True))
    dlg.show()
    dlg._type_combo.setCurrentText("RDP")
    assert not dlg._db_state_cb.isVisible()
    dlg._accept()
    assert dlg.get_machine().db_state is False, "RDP nie ma Stanu bazy"


def test_hospital_window_shows_the_button_only_for_flagged_machines(app, monkeypatch):
    import models
    from PyQt6.QtWidgets import QPushButton
    from ui import detail_panel as dp
    a = models.Machine(ip="192.0.2.15", name="srvDB", db_state=True)
    b = models.Machine(ip="192.0.2.16", name="srvApp")
    h = models.Hospital(name="Szpital Testowy", machines=[a, b])
    p = dp.DetailPanel()
    p.show_hospital(h, [h])
    t = p._machines_table
    btns = [t.cellWidget(r, dp._MACHINES_AKCJE_COL).findChildren(QPushButton, "dbStateButton") for r in range(2)]
    assert len(btns[0]) == 1 and btns[1] == []
    assert t.columnWidth(dp._MACHINES_AKCJE_COL) == dp._MACHINES_AKCJE_WIDTH + dp._DB_STATE_BTN_EXTRA
    called = []
    monkeypatch.setattr(p, "_collect_db_state", lambda m: called.append(m))
    btns[0][0].click()
    assert called == [a]
    a.db_state = False
    p._refresh_machines()
    assert t.columnWidth(dp._MACHINES_AKCJE_COL) == dp._MACHINES_AKCJE_WIDTH, "bez oznaczonych – jak dawniej"


def _ssh_window(app, tmp_path, monkeypatch, machines, flagged_first=True):
    import os
    import sys
    sys.path.insert(0, os.path.dirname(__file__))
    import models
    from ssh_fake_server import FakeServer
    from ui import ssh_panel as sp
    import ui.obserwatorium_dialog as od
    monkeypatch.setenv("HH_DATA_DIR", str(tmp_path / "hh"))
    srv = FakeServer(str(tmp_path))
    monkeypatch.setattr(sp, "_make_client", srv.make_client_patch())
    monkeypatch.setattr(sp.QMessageBox, "warning", lambda *a, **k: None)
    started = []
    monkeypatch.setattr(od.ObsDialog, "start", lambda self: started.append(self))
    for m in machines:
        m.credentials = [models.Credential(login="oracle", password=srv.password)]
    h = models.Hospital(name="Szpital Testowy", machines=machines)
    dlg = sp.SshDialog(machines[0], hospital=h)
    dlg.show()
    return dlg, srv, started


def test_terminal_toolbar_button_follows_the_active_tab(app, tmp_path, monkeypatch):
    import models
    from PyQt6.QtCore import QPoint
    from PyQt6.QtWidgets import QMenu
    db = models.Machine(ip="192.0.2.15", name="srvDB", db_state=True)
    other = models.Machine(ip="192.0.2.16", name="srvApp")
    dlg, srv, started = _ssh_window(app, tmp_path, monkeypatch, [db, other])
    try:
        end = time.monotonic() + 8
        while time.monotonic() < end and not dlg._sessions:
            _pump(app)
        assert dlg._btn_dbstate.isVisible(), "karta maszyny bazodanowej – przycisk na pasku"
        dlg.open_machine(other)
        _pump(app, 0.2)
        assert not dlg._btn_dbstate.isVisible(), "inna maszyna – bez przycisku"
        dlg._tab_widget.setCurrentIndex(0)
        _pump(app)
        assert dlg._btn_dbstate.isVisible()
        db.db_state = False                                          # odznaczone w opcjach przy otwartym oknie
        dlg._update_dbstate_button()
        assert not dlg._btn_dbstate.isVisible()
        shown = []
        monkeypatch.setattr(QMenu, "exec", lambda menu, *a, **k: shown.append([x.text() for x in menu.actions()
                                                                               if x.text()]))
        bar = dlg._tab_widget.tabBar()
        bar.customContextMenuRequested.emit(bar.tabRect(0).center())
        assert shown == [["Duplikuj", "Zamknij"]], "menu karty bez zmian"
    finally:
        dlg.close_without_asking()
        srv.drop()


def test_button_in_hospital_window_connects_and_collects_after_login(app, tmp_path, monkeypatch):
    import models
    db = models.Machine(ip="192.0.2.15", name="srvDB", db_state=True)
    dlg, srv, started = _ssh_window(app, tmp_path, monkeypatch, [db])
    try:
        dlg.collect_db_state_for(db, opened=True)                    # okno dopiero powstało, karta w drodze
        end = time.monotonic() + 10
        while time.monotonic() < end and not started:
            _pump(app, 0.1)
        assert started, "zbieranie ruszyło samo po połączeniu"
        started[0].close()
        from PyQt6.QtCore import QCoreApplication, QEvent
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)   # jak pętla zdarzeń aplikacji
        n = len(dlg._sessions)
        dlg.collect_db_state_for(db)                                 # karta już jest – bez nowej
        _pump(app, 0.5)
        assert len(dlg._sessions) == n and len(started) == 2
        started[1].close()
    finally:
        dlg.close_without_asking()
        srv.drop()


def test_rejected_key_is_named_even_when_the_panel_drops_the_upload(monkeypatch):
    """Panel, który odpowie 401 bez odbioru ciała, na Windows zrywa połączenie (10053) – HH pyta wtedy /ping."""
    calls = []

    def fake_request(url, key, data=None, timeout=30):
        calls.append(url)
        if data is not None:
            raise obs.ObsError("Panel nie odpowiada (http://127.0.0.1:8080): [WinError 10053]", conn=True)
        raise obs.ObsError("Panel odrzucił klucz HospitalHub — sprawdź klucz w ustawieniach panelu.")
    monkeypatch.setattr(obs, "_request", fake_request)
    with pytest.raises(obs.ObsError, match="klucz"):
        obs.send(_payload(), "http://127.0.0.1:8080", "zly")
    assert calls[-1].endswith(obs.PANEL_PING)


# ═══════════════════════════════════════════════════════ HospitalHub Portable: plik zamiast panelu (2026-12-15)

def _pump_until(app, cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end and not cond():
        app.processEvents()
        time.sleep(0.02)
    return cond()


def test_portable_flag_is_set_only_by_the_portable_entry_point(monkeypatch):
    monkeypatch.delenv("HH_PORTABLE", raising=False)
    monkeypatch.setenv("HH_DATA_DIR", "C:/izolacja_testu")          # sama izolacja ustawień to nie Portable
    assert not obs.portable()
    monkeypatch.setenv("HH_PORTABLE", "1")
    assert obs.portable()
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "remote_main.py"),
               encoding="utf-8").read()
    assert 'os.environ["HH_PORTABLE"] = "1"' in src


def test_portable_file_is_what_the_panel_gets_and_loads_back(tmp_path, monkeypatch):
    from datetime import datetime
    monkeypatch.setenv("HH_PORTABLE", "1")
    p = obs.enrich(_payload(placowka=""), "Szpital „Las”", "Baza AMMS", "192.0.2.10", "oracle", "2.0.10",
                   now=datetime(2026, 12, 10, 14, 32))
    assert p["zrodlo"]["aplikacja"] == "HospitalHub Portable"
    f = obs.export_file(p, tmp_path)
    assert f.parent.name == "do_przeniesienia" and f.name == "2026-12-10_Szpital_Las_test-db.json"
    assert obs.export_file(p, tmp_path) == f and len(list(f.parent.iterdir())) == 1      # ten sam dzień – nadpisany
    back = obs.load_file(f)
    assert back == json.loads(json.dumps(p))                           # bez zmian: dokładnie to, co poszłoby do panelu
    obs.export_file(dict(p, dzien="2026-12-11"), tmp_path)
    assert len(list(f.parent.glob("*.json"))) == 2


def test_machine_panel_json_gets_day_from_measurement_and_bad_files_are_named(tmp_path):
    raw = _payload(placowka="")                       # ręczne `obserwator wizyta --panel` – bez tego, co dopisuje HH
    f = tmp_path / "srvdb_2026-12-10.panel.json"
    f.write_text(json.dumps(raw), encoding="ascii")
    p = obs.load_file(f)
    assert re.fullmatch(r"2026-12-1[01]", p["dzien"]) and p["zrodlo"]["plik"] == f.name   # 13:00 UTC → dzień lokalny
    bad = tmp_path / "notatki.json"
    bad.write_text('{"format": "inny/1"}', encoding="utf-8")
    with pytest.raises(obs.ObsError, match="notatki.json — to nie jest plik stanu bazy"):
        obs.load_file(bad)
    junk = tmp_path / "zdjecie.json"
    junk.write_bytes(b"\x89PNG\r\n")
    with pytest.raises(obs.ObsError, match="zdjecie.json"):
        obs.load_file(junk)
    nohost = tmp_path / "bez_hosta.json"
    nohost.write_text(json.dumps(_payload(maszyna={"host": ""})), encoding="utf-8")
    with pytest.raises(obs.ObsError, match="nazwy maszyny"):
        obs.load_file(nohost)
    with pytest.raises(obs.ObsError, match="odczytać"):
        obs.load_file(tmp_path / "nie_ma.json")


def test_load_files_asks_once_for_a_missing_facility_name(tmp_path):
    from ui.obserwatorium_dialog import load_files
    a = tmp_path / "a.panel.json"
    b = tmp_path / "b.json"
    c = tmp_path / "c.json"
    a.write_text(json.dumps(_payload(placowka="")), encoding="utf-8")
    b.write_text(json.dumps(_payload(placowka="", maszyna={"host": "inna-db"})), encoding="utf-8")
    c.write_text("nie json", encoding="utf-8")
    asked = []
    items = load_files([str(a), str(b), str(c)], lambda hosts: asked.append(hosts) or "Szpital Nowy")
    assert asked == [["inna-db", "test-db"]]
    assert [it[1]["placowka"] if it[1] else None for it in items] == ["Szpital Nowy", "Szpital Nowy", None]
    assert "c.json" in items[2][2]
    items = load_files([str(a)], lambda hosts: None)                    # anulowane – plik pominięty z powodem
    assert items[0][1] is None and "placówki" in items[0][2]


def test_portable_dialog_offers_the_file_not_the_panel(app, tmp_path, monkeypatch):
    from PyQt6.QtGui import QGuiApplication
    from PyQt6.QtWidgets import QLabel
    from ui.obserwatorium_dialog import ObsDialog, STEP_FILE
    monkeypatch.setenv("HH_PORTABLE", "1")
    p = obs.enrich(_payload(), "Szpital Testowy", "Baza", "192.0.2.10", "oracle", "dev")
    f = obs.export_file(p, tmp_path)
    dlg = ObsDialog(None, None, "Szpital Testowy", "Baza", "192.0.2.10", "oracle")
    texts = lambda: [w.text() for w in dlg.findChildren(QLabel)]       # noqa: E731
    assert any("plik dla panelu" in t for t in texts()) and any(t == STEP_FILE for t in texts())
    assert not dlg._btn_settings.isVisibleTo(dlg)
    dlg._on_progress("konto", "x")
    dlg._on_progress("panel", "Zapisuję plik")
    dlg._on_done({"payload": p, "output": "", "info": {}, "html": "", "sent": False, "send_error": "",
                  "view": None, "queued": 0, "flushed": 0, "configured": False, "file": str(f)})
    assert any("Wyślij stan bazy z pliku do panelu AMMS" in t for t in texts())
    assert not any("nie jest jeszcze ustawiony" in t for t in texts())
    for b in (dlg._btn_show, dlg._btn_copy, dlg._btn_save_as):
        assert b.isVisibleTo(dlg)
    assert not dlg._btn_panel.isVisibleTo(dlg)
    dlg._copy_file()
    urls = QGuiApplication.clipboard().mimeData().urls()
    assert [u.toLocalFile().replace("\\", "/").lower() for u in urls] == [str(f).replace("\\", "/").lower()]
    target = tmp_path / "kopia.json"
    import ui.obserwatorium_dialog as od
    monkeypatch.setattr(od.QFileDialog, "getSaveFileName", lambda *a, **k: (str(target), ""))
    dlg._save_file_as()
    assert target.read_bytes() == f.read_bytes()
    dlg.close()
    # nie udało się zapisać – bez przycisków pliku, z powodem
    dlg = ObsDialog(None, None, "Szpital Testowy", "Baza", "192.0.2.10", "oracle")
    dlg._on_done({"payload": p, "output": "", "info": {}, "html": "", "sent": False, "send_error": "",
                  "view": None, "queued": 0, "flushed": 0, "configured": False, "file_error": "dysk pełny"})
    assert any("dysk pełny" in t for t in texts()) and not dlg._btn_copy.isVisibleTo(dlg)
    dlg.close()


def test_portable_worker_writes_the_file_and_never_calls_the_panel(app, tmp_path, monkeypatch):
    import config
    import ui.obserwatorium_dialog as od
    monkeypatch.setenv("HH_PORTABLE", "1")
    monkeypatch.setattr(obs, "obs_dir", lambda: tmp_path)
    monkeypatch.setattr(obs, "collect", lambda *a, **k: (_payload(), "wyjście", {}))
    monkeypatch.setattr(config, "load_obs_panel", lambda: {"url": "http://192.0.2.1:8080", "key": "k"})
    monkeypatch.setattr(obs, "send", lambda *a, **k: pytest.fail("Portable nie wysyła do panelu"))
    pyz = tmp_path / "o.pyz"
    pyz.write_bytes(PYZ)
    w = od._CollectWorker(None, str(pyz), "Szpital Testowy", "Baza", "192.0.2.10", "oracle", "dev", to_file=True)
    got = []
    w.done.connect(got.append)
    w.failed.connect(lambda *a: got.append(a))
    w.start()
    assert _pump_until(app, lambda: got)
    w.wait(5000)
    r = got[0]
    assert isinstance(r, dict) and os.path.isfile(r["file"]) and os.path.isfile(r["html"])
    assert obs.load_file(r["file"])["placowka"] == "Szpital Testowy" and not list(obs.outbox_dir(tmp_path).glob("*"))


def test_send_files_dialog_sends_queues_and_reports(app, panel, tmp_path, monkeypatch):
    import config
    from PyQt6.QtWidgets import QLabel
    from ui.obserwatorium_dialog import SendFilesDialog, load_files
    monkeypatch.setattr(obs, "obs_dir", lambda: tmp_path / "hh")
    good = tmp_path / "2026-12-10_Szpital_test-db.json"
    good.write_text(json.dumps(obs.enrich(_payload(), "Szpital Testowy", "Baza", "192.0.2.10", "oracle", "dev")),
                    encoding="utf-8")
    bad = tmp_path / "zly.json"
    bad.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(config, "load_obs_panel", lambda: {"url": panel, "key": "sekret"})
    dlg = SendFilesDialog(None, load_files([str(good), str(bad)]))
    dlg.start()
    assert _pump_until(app, lambda: dlg._worker.isFinished() and len(dlg._infos) == 1)
    app.processEvents()
    texts = [w.text() for w in dlg.findChildren(QLabel)]
    assert _Panel.received and _Panel.received[0]["maszyna"]["host"] == "test-db"
    assert any("przyjęto: Szpital Testowy, dzień" in t for t in texts) and any("zly.json" in t for t in texts)
    assert dlg._btn_panel.isVisibleTo(dlg) and dlg._btn_report.isVisibleTo(dlg)
    assert list((tmp_path / "hh" / "raporty").rglob("*.html"))           # kopia raportu u siebie
    dlg.close()
    # panel nie odpowiada – plik czeka w kolejce i pójdzie przy następnej wysyłce
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    monkeypatch.setattr(config, "load_obs_panel", lambda: {"url": "http://127.0.0.1:%d" % port, "key": "sekret"})
    dlg = SendFilesDialog(None, load_files([str(good)]))
    dlg.start()
    assert _pump_until(app, lambda: dlg._worker.isFinished() and dlg._infos)
    assert len(obs.queued(tmp_path / "hh")) == 1
    dlg.close()


def test_portable_machine_menu_has_db_state_only_for_flagged_ssh(app):
    import models
    from ui.remote_panel import RemoteMachinesPanel
    db = models.Machine(name="Baza", ip="192.0.2.10", connection_type="SSH")
    db.db_state = True
    app_m = models.Machine(name="Aplikacja", ip="192.0.2.11", connection_type="SSH")
    h = models.Hospital(name="Szpital Testowy", machines=[db, app_m])
    panel_w = RemoteMachinesPanel([h])
    got = []
    panel_w.db_state_machine.connect(got.append)
    keys = {id(it): k for k, it in panel_w._items.items()}
    acts = lambda m: {a.text(): a for a in panel_w._menu(keys[id(m)]).actions()}   # noqa: E731
    assert "Stan bazy → plik dla panelu AMMS" in acts(db)
    assert not any("Stan bazy" in t for t in acts(app_m))
    acts(db)["Stan bazy → plik dla panelu AMMS"].trigger()
    assert got == [db]
