"""Stan bazy → panel AMMS (2026-12-10): jedno kliknięcie w oknie SSH zbiera stan bazy Oracle z maszyny.

Na maszynie pracuje program HH Obserwatorium (``obserwator.pyz``, dołączony do HospitalHub). Tylko czyta:
stałe zapytania SELECT do bazy i zajętość dysków; nic nie zmienia w bazie ani w systemie poza własnym katalogiem.
HospitalHub robi wszystko przez to samo połączenie SSH co terminal (osobne kanały exec, terminal zostaje wolny):

  1. rozpoznaje konto i katalog programu: root → /opt/obserwator; oracle → /opt/obserwator, jeśli wolno tam pisać,
     inaczej ~/obserwator (program sam trzyma jedną historię na maszynę, niezależnie od konta),
  2. wgrywa program, gdy go nie ma albo różni się od dołączonego (SHA-256), i sprawdza sumę po wgraniu,
  3. uruchamia ``sh obserwator.pyz wizyta --placowka <szpital> --panel`` (root sam przechodzi na właściciela Oracle),
  4. pobiera paczkę ``*.panel.json`` i usuwa ją z maszyny (raport .html i pakiet .obs zostają w wizyty/, 30 ostatnich),
  5. zapisuje raport u siebie i wysyła paczkę do panelu: ``POST <panel>/api/hh/wizyta`` z nagłówkiem ``X-HH-Klucz``.
     Panel nie odpowiada → paczka czeka w kolejce i idzie przy następnym zbieraniu.

Umowa z panelem (co panel ma przyjąć i jak pokazać): hh_obserwatorium/docs/dla_panelu/ (repo HH Obserwatorium).

HospitalHub Portable (2026-12-15) działa na zdalnej maszynie szpitala, skąd panelu na komputerze technika nie widać:
zamiast wysyłki zapisuje tę samą paczkę jako plik (``do_przeniesienia/``). Technik przenosi plik na swój komputer
(schowek RDP, udział) i w HospitalHub wysyła go do panelu: Plik → „Wyślij stan bazy z pliku do panelu AMMS…”
(``load_file`` przyjmuje też ``*.panel.json`` z ręcznego ``obserwator wizyta --panel`` na maszynie).
"""
from __future__ import annotations

import base64
import getpass
import hashlib
import json
import os
import re
import shlex
import sys
import tempfile
import threading
import zlib
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PYZ_NAME = "obserwator.pyz"
FORMAT = "hh-obserwator-panel/1"
MARKER = "OBS-PANEL: "
PANEL_POST = "/api/hh/wizyta"
PANEL_PING = "/api/hh/ping"
KEY_HEADER = "X-HH-Klucz"
DEFAULT_PANEL = "http://127.0.0.1:8080"
EOF_GRACE = 10          # s po kodzie wyjścia na resztę danych i EOF
MAX_PAYLOAD = 25 * 2 ** 20
KEEP_REPORTS = 60

PROBE_TIMEOUT = 25
UPLOAD_TIMEOUT = 180
RUN_TIMEOUT = 900
FETCH_TIMEOUT = 180


class ObsError(Exception):
    """Błąd do pokazania użytkownikowi; ``details`` – końcówka wyjścia z maszyny (Szczegóły)."""

    def __init__(self, message: str, details: str = "", conn: bool = False):
        super().__init__(message)
        self.details = details
        self.conn = conn          # brak połączenia z panelem (kolejka, ponowna próba)


class ObsTimeout(ObsError):
    """Maszyna nie odpowiedziała na jedno polecenie w zadanym czasie (połączenie dalej działa)."""


class Cancelled(ObsError):
    def __init__(self):
        super().__init__("Przerwano.")


# ───────────────────────────────────────────── program dołączony do HospitalHub

def bundled_pyz() -> str | None:
    """Ścieżka do dołączonego obserwator.pyz: exe (PyInstaller, ``_internal/obserwator``), źródła
    (``third_party/obserwator``) albo zmienna HH_OBSERWATOR_PYZ (do prób z nowszą wersją)."""
    kandydaci = [os.environ.get("HH_OBSERWATOR_PYZ", "")]
    base = getattr(sys, "_MEIPASS", None)
    if base:
        kandydaci.append(os.path.join(base, "obserwator", PYZ_NAME))
    kandydaci.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "third_party", "obserwator", PYZ_NAME))
    for k in kandydaci:
        if k and os.path.isfile(k):
            return k
    return None


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ───────────────────────────────────────────── polecenia na maszynie

class ParamikoRemote:
    """Jedno polecenie = jeden kanał exec na istniejącym połączeniu (bez PTY, terminal nietknięty)."""

    def __init__(self, client, cancel: threading.Event | None = None):
        self._client = client
        self._cancel = cancel or threading.Event()

    def run(self, cmd: str, stdin: bytes | None = None, timeout: float = 60) -> tuple[int, bytes, bytes]:
        transport = self._client.get_transport() if self._client is not None else None
        if transport is None or not transport.is_active():
            raise ObsError("Połączenie SSH z maszyną jest zamknięte — połącz się ponownie.")
        chan = transport.open_session(timeout=15)
        try:
            chan.settimeout(0.0)
            chan.exec_command(cmd)
            if stdin is not None:
                self._send_all(chan, stdin, timeout)
                chan.shutdown_write()
            out, err = bytearray(), bytearray()
            exited_at = 0.0
            deadline = time.monotonic() + timeout
            while True:
                if self._cancel.is_set():
                    raise Cancelled()
                got = False
                if chan.recv_ready():
                    out += chan.recv(65536)
                    got = True
                if chan.recv_stderr_ready():
                    err += chan.recv_stderr(65536)
                    got = True
                if len(out) > MAX_PAYLOAD + 2 ** 20:
                    raise ObsError("Maszyna zwróciła za dużo danych.")
                if not got:
                    # koniec dopiero na EOF kanału: prawdziwy sshd potrafi wysłać kod wyjścia, zanim dotrze cała
                    # treść (duży wynik przez VPN) – czytanie do exit_status ucinało JSON (test 2026-12-10, OL 9.7)
                    if (chan.eof_received or chan.closed) and not chan.recv_ready() and not chan.recv_stderr_ready():
                        break
                    if chan.exit_status_ready():
                        exited_at = exited_at or time.monotonic()
                        if time.monotonic() - exited_at > EOF_GRACE:
                            break
                    if time.monotonic() > deadline:
                        raise ObsTimeout("Maszyna nie odpowiedziała w ciągu %d s." % timeout,
                                       (out + err).decode("utf-8", "replace")[-4000:])
                    time.sleep(0.03)
            code = chan.recv_exit_status() if chan.exit_status_ready() else -1
            return code, bytes(out), bytes(err)
        finally:
            try:
                chan.close()
            except Exception:
                pass

    def _send_all(self, chan, data: bytes, timeout: float) -> None:
        view, deadline = memoryview(data), time.monotonic() + timeout
        while view:
            if self._cancel.is_set():
                raise Cancelled()
            if chan.send_ready():
                n = chan.send(view[:32768])
                view = view[n:]
            elif time.monotonic() > deadline:
                raise ObsError("Wgrywanie programu trwało za długo.")
            else:
                time.sleep(0.01)


def q(s: str) -> str:
    return shlex.quote(s)


PROBE = r"""u=$(id -u 2>/dev/null); n=$(id -un 2>/dev/null)
[ -n "$HOME" ] || HOME=$(cd ~ 2>/dev/null && pwd)
if [ "$u" = 0 ]; then d=/opt/obserwator
elif [ -d /opt/obserwator ] && [ -w /opt/obserwator ]; then d=/opt/obserwator
else d="$HOME/obserwator"; fi
echo "UID=$u"; echo "USER=$n"; echo "DIR=$d"
if [ -f "$d/obserwator.pyz" ]; then echo "SHA=$(sha256sum "$d/obserwator.pyz" 2>/dev/null | cut -d' ' -f1)"; fi
if [ -f "$d/historia.json.gz" ]; then echo "HIST=1"; fi
if [ -r /etc/os-release ]; then echo "OS=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"')"
elif [ -r /etc/oracle-release ]; then echo "OS=$(head -n 1 /etc/oracle-release)"
elif [ -r /etc/redhat-release ]; then echo "OS=$(head -n 1 /etc/redhat-release)"; fi
for p in python3 /usr/libexec/platform-python python3.12 python3.11 python3.9 python3.8 python3.6 \
         /opt/rh/rh-python38/root/usr/bin/python3 /opt/rh/rh-python36/root/usr/bin/python3 python; do
  command -v "$p" >/dev/null 2>&1 || continue
  "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' >/dev/null 2>&1 && { echo "PY=$p"; break; }
done
for f in /etc/oratab /var/opt/oracle/oratab; do
  [ -r "$f" ] && { sed -e 's/#.*//' "$f" | awk -F: 'NF >= 2 && $1 != "" {print "ORATAB=" $1 ":" $3}'; break; }
done
ps -eo args= 2>/dev/null | awk '{ if (match($1, /^(ora|xe)_pmon_/)) print "PMON=" substr($1, RLENGTH + 1) }'
"""


def parse_probe(text: str) -> dict:
    info = {"uid": "", "user": "", "dir": "", "sha": "", "os": "", "py": "", "hist": "", "dbs": []}
    oratab, pmon = [], []
    for line in text.splitlines():
        k, _, v = line.partition("=")
        if k in ("UID", "USER", "DIR", "SHA", "OS", "PY", "HIST"):
            info[k.lower()] = v.strip()
        elif k == "ORATAB":
            sid, _, auto = v.strip().partition(":")
            oratab.append((sid.strip(), auto.strip().upper() == "Y"))
        elif k == "PMON" and re.fullmatch(r"\w+", v.strip()):
            pmon.append(v.strip())
    info["dbs"] = databases(oratab, pmon)
    if not info["dir"].startswith("/") or "\n" in info["dir"]:
        raise ObsError("Nie rozpoznano katalogu na maszynie (to nie wygląda na Linux).", text[-2000:])
    return info


def databases(oratab: list, pmon: list) -> list[dict]:
    """Bazy do wyboru przed zbieraniem – te same, które zbada program: działające (proces pmon) i z autostartem Y
    w oratab; bez ASM (+ASM), -MGMTDB i wpisów domyślnych. Nazwa jak w raporcie (SID wielkimi literami)."""
    seen, out = set(), []
    for sid, auto in oratab + [(p, False) for p in pmon]:
        if not re.fullmatch(r"\w+", sid or "") or sid.upper() in seen or not (sid in pmon or auto):
            continue
        seen.add(sid.upper())
        out.append({"name": sid.upper(), "running": sid in pmon})
    return out


# Wszystko w katalogu programu (wgranie, uruchomienie, historia, pobranie i usunięcie wyniku) robi właściciel tego
# katalogu. Konto root nie pisze do katalogu, który należy do kogoś innego (dowiązanie podłożone w takim katalogu
# przekierowałoby zapis roota na dowolny plik systemu) i nie uruchamia niczego, co ten ktoś mógł podmienić.
# Katalog zakłada root (/opt jest tylko jego) i oddaje właścicielowi działającego procesu pmon – takiego procesu nie
# podrobi nikt poza rootem. Bez działającej bazy katalog zostaje roota (wtedy tylko root może w nim pisać).
OWNER_SH = r"""d=%(dir)s
if [ "$(id -u)" = 0 ]; then
  if [ ! -d "$d" ]; then
    [ %(create)s = 1 ] || exit 0
    mkdir -p "$d" && chmod 700 "$d" || exit 1
  fi
  o=$(stat -c %%U "$d" 2>/dev/null)
  if [ "$o" = root ] && [ %(create)s = 1 ]; then
    u=$(ps -eo uid=,args= 2>/dev/null | awk '$2 ~ /^(ora|xe)_pmon_/ && $1 != 0 {print $1; exit}')
    p=$(getent passwd "$u" 2>/dev/null)
    if [ -n "$u" ] && [ -n "$p" ]; then
      n=${p%%%%:*}; g=$(echo "$p" | cut -d: -f4)
      chown -R "$n:$g" "$d" && o=$n
    fi
  fi
  if [ -n "$o" ] && [ "$o" != root ]; then
    r=$(command -v runuser 2>/dev/null) || r=su    # runuser: bez PAM-owego sprawdzania hasła (wygasłe hasło oracle)
    exec "$r" -s /bin/sh "$o" -c %(as_user)s
  fi
fi
exec sh -c %(inner)s"""


def as_owner(directory: str, inner: str, create: bool = False) -> str:
    """Polecenie ``inner`` wykonane w imieniu właściciela katalogu programu (konto root → ``su`` na niego).
    ``create`` – katalog wolno założyć/przejąć (wgranie, zapis); bez tego brak katalogu = pusty wynik."""
    return OWNER_SH % {"dir": q(directory), "create": "1" if create else "0", "inner": q(inner),
                       "as_user": q("OBS_WIZYTA_JAKO=1; export OBS_WIZYTA_JAKO; " + inner)}


def inner_from_owner_cmd(cmd: str) -> str:
    """Polecenie właściwe z ``as_owner`` (testy i diagnostyka)."""
    last = cmd.rstrip().splitlines()[-1]
    return shlex.split(last)[-1] if last.startswith("exec sh -c ") else cmd


def save_cmd(directory: str, name: str, data: bytes, umask: str = "077", mode: str = "") -> str:
    """Zapis pliku: do świeżego pliku z mktemp (losowa nazwa, utworzony na nowo – podłożone dowiązanie nie zadziała),
    suma sprawdzona PRZED podmianą (zerwane połączenie nie zastąpi dobrego pliku uciętym), potem mv."""
    d = directory.rstrip("/")
    want = sha256(data)
    return ("umask %s; mkdir -p %s && t=$(mktemp %s) || exit 1; "
            "if cat > \"$t\" && [ \"$(sha256sum < \"$t\" | cut -d' ' -f1)\" = %s ]; then %smv -f \"$t\" %s && echo %s; "
            "else rm -f \"$t\"; exit 1; fi"
            % (umask, q(d), q("%s/.%s.XXXXXX" % (d, name)), want, ("chmod %s \"$t\" && " % mode) if mode else "",
               q(d + "/" + name), want))


def upload_cmd(directory: str, pyz: bytes) -> str:
    return save_cmd(directory, PYZ_NAME, pyz, umask="022", mode="644")


def run_cmd(directory: str, placowka: str, bazy: list | None = None) -> str:
    plac = (" --placowka " + q(placowka)) if placowka else ""
    if bazy is not None:
        plac += " --bazy " + q(",".join(bazy))
    return "cd %s && PYTHONIOENCODING=utf-8 sh %s wizyta%s --panel 2>&1" % (q(directory), PYZ_NAME, plac)


def panel_path_from_output(text: str) -> str | None:
    """Ścieżka paczki z wyjścia programu. Może leżeć poza katalogiem programu (historia w ~oracle/obserwator
    z wcześniejszej wizyty jako oracle) – pobranie i usunięcie i tak idą w imieniu właściciela, nie roota."""
    path = None
    for line in text.splitlines():
        if line.startswith(MARKER):
            path = line[len(MARKER):].strip()
    if not path or not path.startswith("/") or not path.endswith(".panel.json") or "\x00" in path or "/../" in path:
        return None
    return path


def tail(text: str, lines: int = 40) -> str:
    return "\n".join(text.rstrip().splitlines()[-lines:])


def collect(remote, pyz: bytes, placowka: str, progress=lambda key, text="": None,
            confirm_install=lambda info: True, choose_dbs=lambda info: None) -> tuple[dict, str, dict]:
    """Zbiera stan z maszyny. Zwraca (paczka z maszyny, wyjście programu, rozpoznanie konta).

    ``progress(krok, tekst)`` – kroki: konto, program, zbieranie, pobieranie; krok „log” – wiersz do Szczegółów
    w trakcie. ``confirm_install(info)`` – wołane, gdy programu na maszynie jeszcze nie ma (pierwsze zbieranie);
    False przerywa bez zmian na maszynie. ``choose_dbs(info)`` – lista nazw baz do zbadania (None = wszystkie);
    ``info["dbs"]`` – bazy wykryte na maszynie."""
    progress("konto", "Sprawdzam konto i katalog na maszynie")
    code, out, err = remote.run(PROBE, timeout=PROBE_TIMEOUT)
    info = parse_probe((out + err).decode("utf-8", "replace"))
    progress("konto", "%s%s" % (info["user"] or "?", (" · " + info["os"]) if info["os"] else ""))
    bazy = choose_dbs(info)
    if bazy is not None:
        if not bazy:
            raise Cancelled()
        info["chosen"] = bazy
        progress("log", "Bazy do zbadania: %s (z %d)" % (", ".join(bazy), len(info["dbs"])))
    if not info["py"]:
        return collect_without_python(remote, placowka, info, progress, confirm_install)
    want = sha256(pyz)
    if info["sha"] == want:
        progress("program", "aktualny · %s" % info["dir"])
    else:
        if not info["sha"] and not confirm_install(info):
            raise Cancelled()
        progress("program", ("Aktualizuję program w %s" if info["sha"] else "Wgrywam program do %s") % info["dir"])
        code, out, err = remote.run(as_owner(info["dir"], upload_cmd(info["dir"], pyz), create=True), stdin=pyz,
                                    timeout=UPLOAD_TIMEOUT)
        got = out.decode("ascii", "replace").strip().splitlines()
        if code != 0 or not got or got[-1].strip() != want:
            raise ObsError("Nie udało się wgrać programu do %s." % info["dir"],
                           (out + err).decode("utf-8", "replace")[-3000:])
        info["sha"] = want
        progress("program", "wgrany · %s" % info["dir"])
    progress("zbieranie", "Zbieram dane z bazy (zwykle 10–60 s)")
    t0 = time.monotonic()
    code, out, err = remote.run(as_owner(info["dir"], run_cmd(info["dir"], placowka, info.get("chosen"))),
                                timeout=RUN_TIMEOUT)
    text = (out + err).decode("utf-8", "replace")
    path = panel_path_from_output(text)
    if not path:
        raise ObsError(_explain_failure(text, code), tail(text))
    progress("zbieranie", "gotowe w %.0f s" % max(1, time.monotonic() - t0))
    progress("pobieranie", "Pobieram wynik")
    code, raw, err = remote.run(as_owner(info["dir"], fetch_cmd(path)), timeout=FETCH_TIMEOUT)
    data = unwrap_fetch(raw, err)
    payload = parse_payload(data)
    remote.run(as_owner(info["dir"], "rm -f -- %s" % q(path)), timeout=PROBE_TIMEOUT)   # dopiero po udanym odczycie – inaczej zostaje do diagnozy
    progress("pobieranie", "%d KB" % max(1, len(data) // 1024))
    return payload, text, info


# ───────────────────────────────────────────── tryb bez Pythona (stare systemy, np. Oracle Linux 6)

STATE_FILES = ("agent.json", "historia.json.gz")   # to, co program trzyma na maszynie (identyfikator, historia)
MAX_STATE = 20 * 2 ** 20                # historia z maszyny: po przycięciu kilkadziesiąt KB
MAX_STATE_UNPACKED = 200 * 2 ** 20      # po rozpakowaniu – ochrona przed „bombą” gzip z maszyny


def load_obserwator():
    """Pakiet obserwator z dołączonego obserwator.pyz (zipimport) – ten sam kod kontroli, prognoz i raportu."""
    pyz = bundled_pyz()
    if not pyz:
        raise ObsError("W instalacji HospitalHub brakuje programu HH Obserwatorium (obserwator.pyz).")
    if pyz not in sys.path:
        sys.path.append(pyz)                # na końcu: nie przesłania modułów samego HospitalHub
    try:
        from obserwator import zdalny
    except ImportError as e:
        raise ObsError("Dołączony program HH Obserwatorium jest za stary na tryb bez Pythona.", str(e))
    return zdalny


def fetch_b64_cmd(path: str) -> str:
    """Plik binarny (historia .gz) w base64 między znacznikami; brak pliku – pusty wynik bez znaczników."""
    return ("f=%s; [ -f \"$f\" ] || exit 0; printf 'OBS-SIZE %%s\\n' \"$(wc -c < \"$f\")\"; "
            "printf '<<<OBS-BEGIN>>>\\n'; base64 < \"$f\"; printf '\\n<<<OBS-END>>>\\n'" % q(path))


def unwrap_b64(raw: bytes, err: bytes = b"") -> bytes | None:
    if FETCH_BEGIN not in raw:
        return None                                              # pliku nie ma
    body = unwrap_fetch(raw.replace(b"OBS-SIZE", b"OBS-B64SIZE"), err)   # rozmiar sprawdzamy po dekodowaniu
    try:
        data = base64.b64decode(b"".join(body.split()), validate=True)
    except ValueError as e:
        raise ObsError("Plik z maszyny dotarł uszkodzony.", str(e))
    m = re.search(rb"OBS-SIZE\s+(\d+)", raw[:raw.find(FETCH_BEGIN)])
    if m and int(m.group(1)) != len(data):
        raise ObsError("Plik z maszyny dotarł niepełny (%d z %s B)." % (len(data), m.group(1).decode()))
    return data


def _check_state_size(name: str, data: bytes) -> None:
    """Plik stanu z maszyny przed przekazaniem do obliczeń: rozsądny rozmiar, także po rozpakowaniu."""
    if len(data) > MAX_STATE:
        raise ObsError("Plik %s na maszynie jest podejrzanie duży (%d MB) – nie wczytuję." % (name, len(data) >> 20))
    if not name.endswith(".gz"):
        return
    d, total, buf = zlib.decompressobj(16 + zlib.MAX_WBITS), 0, data
    try:
        while buf:
            total += len(d.decompress(buf, 1 << 20))
            if total > MAX_STATE_UNPACKED:
                raise ObsError("Plik %s na maszynie rozpakowuje się do ponad %d MB – nie wczytuję."
                               % (name, MAX_STATE_UNPACKED >> 20))
            buf = d.unconsumed_tail
    except zlib.error:
        pass                                # uszkodzony – obsłuży go wczytanie historii (zacznie od nowa)


def collect_without_python(remote, placowka: str, info: dict, progress, confirm_install) -> tuple[dict, str, dict]:
    """Stary system bez Pythona 3: polecenia powłoki przez SSH (sqlplus, df, find), obliczenia w HospitalHub.
    Na maszynie nic się nie instaluje – zostaje tylko historia pomiarów (ten sam plik co w trybie z programem)."""
    info["mode"] = "zdalny"
    progress("program", "bez Pythona 3 na maszynie – nic nie instaluję, zbieram poleceniami systemu")
    if not info.get("hist") and not confirm_install(info):
        raise Cancelled()
    zdalny = load_obserwator()
    with tempfile.TemporaryDirectory(prefix="hh_obs_") as tmp:
        before = {}
        for name in STATE_FILES:
            code, raw, err = remote.run(as_owner(info["dir"], fetch_b64_cmd(info["dir"].rstrip("/") + "/" + name)),
                                        timeout=FETCH_TIMEOUT)
            data = unwrap_b64(raw, err)
            if data is not None:
                _check_state_size(name, data)
                before[name] = data
                with open(os.path.join(tmp, name), "wb") as f:
                    f.write(data)
        progress("zbieranie", "Zbieram dane z bazy (sqlplus, df) – na bieżąco w Szczegółach")
        t0 = time.monotonic()

        def log(text):
            progress("log", "%5.0f s  %s" % (time.monotonic() - t0, text))

        def run(cmd, stdin=None, timeout=60):
            try:
                return remote.run(cmd, stdin=stdin, timeout=min(timeout, RUN_TIMEOUT))
            except ObsTimeout as e:         # jedno polecenie bez odpowiedzi – błąd jednej kontroli, nie wizyty
                raise TimeoutError(str(e)) from e
        try:
            payload, text = zdalny.wizyta(run, tmp, placowka, bazy=info.get("chosen"), log=log)
        except ObsError:
            raise
        except Exception as e:  # noqa: BLE001 – błąd w obliczeniach albo w przeglądzie maszyny: do Szczegółów
            import traceback
            raise ObsError("Nie udało się zebrać stanu bez Pythona: %s" % e, traceback.format_exc()[-3000:])
        progress("zbieranie", "gotowe w %.0f s" % max(1, time.monotonic() - t0))
        progress("pobieranie", "Zapisuję historię na maszynie")
        for name in STATE_FILES:
            path = os.path.join(tmp, name)
            if not os.path.isfile(path):
                continue
            with open(path, "rb") as f:
                data = f.read()
            if before.get(name) == data:
                continue                    # bez zmian (agent.json zwykle) – nie zapisujemy
            code, out, err = remote.run(as_owner(info["dir"], save_cmd(info["dir"], name, data), create=True),
                                        stdin=data, timeout=UPLOAD_TIMEOUT)
            got = out.decode("ascii", "replace").split()
            if code != 0 or not got or got[-1] != sha256(data):
                raise ObsError("Nie udało się zapisać historii na maszynie (%s)." % info["dir"],
                               (out + err).decode("utf-8", "replace")[-2000:])
    payload = parse_payload(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    progress("pobieranie", "historia zapisana · %s" % info["dir"])
    return payload, text, info


FETCH_BEGIN, FETCH_END = b"<<<OBS-BEGIN>>>\n", b"\n<<<OBS-END>>>"


def fetch_cmd(path: str) -> str:
    """Wynik między znacznikami + rozmiar pliku: to, co wypisze .bashrc konta, nie psuje JSON-a, a ucięcie widać."""
    return ("f=%s; printf 'OBS-SIZE %%s\\n' \"$(wc -c < \"$f\")\"; printf '<<<OBS-BEGIN>>>\\n'; cat -- \"$f\"; "
            "printf '\\n<<<OBS-END>>>\\n'" % q(path))


def _peek(b: bytes, n: int = 400) -> str:
    t = b.decode("utf-8", "replace")
    return t if len(t) <= 2 * n else t[:n] + "\n[…]\n" + t[-n:]


def unwrap_fetch(raw: bytes, err: bytes = b"") -> bytes:
    diag = "Pobrano %d B.\n--- stdout ---\n%s\n--- stderr ---\n%s" % (len(raw), _peek(raw), _peek(err))
    i = raw.find(FETCH_BEGIN)
    j = raw.rfind(FETCH_END)
    if i < 0:
        raise ObsError("Nie udało się pobrać wyniku z maszyny.", diag)
    if j < i:
        raise ObsError("Wynik z maszyny dotarł niepełny (przerwane pobieranie).", diag)
    data = raw[i + len(FETCH_BEGIN):j]
    m = re.search(rb"OBS-SIZE\s+(\d+)", raw[:i])
    if m and int(m.group(1)) != len(data):
        raise ObsError("Wynik z maszyny dotarł niepełny (%d z %s B)." % (len(data), m.group(1).decode()), diag)
    return data


def _explain_failure(text: str, code: int) -> str:
    if "brak Pythona 3.6" in text:
        return "Na maszynie nie ma Pythona 3.6 lub nowszego."
    if code == 127 or "not found" in text and "obserwator" in text:
        return "Nie udało się uruchomić programu na maszynie."
    return "Program na maszynie zakończył się bez wyniku (kod %s)." % code


def parse_payload(data: bytes) -> dict:
    if len(data) > MAX_PAYLOAD:
        raise ObsError("Wynik z maszyny jest za duży (%d MB)." % (len(data) // 2 ** 20))
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise ObsError("Wynik z maszyny nie jest poprawnym JSON-em.",
                       "%s\nRozmiar %d B.\n%s" % (e, len(data), _peek(data)))
    if not isinstance(payload, dict) or payload.get("format") != FORMAT:
        raise ObsError("Nieznany format wyniku z maszyny (%s)." % (payload.get("format") if isinstance(payload, dict) else "?"))
    if not isinstance(payload.get("podsumowanie"), dict) or not isinstance(payload.get("raport_html"), str):
        raise ObsError("Wynik z maszyny jest niepełny.")
    return payload


# ───────────────────────────────────────────── paczka dla panelu i kopia u siebie

def portable() -> bool:
    """HospitalHub Portable (zdalna maszyna szpitala, remote_main ustawia HH_PORTABLE): panel AMMS jest na komputerze
    technika, więc stan bazy idzie do pliku, nie do panelu."""
    return os.environ.get("HH_PORTABLE") == "1"


def enrich(payload: dict, hospital: str, machine: str, address: str, login: str, hh_version: str,
           now: datetime | None = None) -> dict:
    """Dopisuje to, co wie HospitalHub: dzień (lokalnie), kto i skąd zbierał, nazwy z vaulta."""
    now = (now or datetime.now()).astimezone()
    payload = dict(payload)
    payload["dzien"] = now.strftime("%Y-%m-%d")
    payload["zebrano"] = now.isoformat(timespec="seconds")
    try:
        user = getpass.getuser()
    except Exception:
        user = ""
    payload["zrodlo"] = {"aplikacja": "HospitalHub Portable" if portable() else "HospitalHub", "wersja": hh_version,
                         "konto_ssh": login, "uzytkownik": user}
    payload["hh"] = {"szpital": hospital, "maszyna": machine, "adres": address}
    if hospital and not payload.get("placowka"):
        payload["placowka"] = hospital
    return payload


def _safe(name: str, limit: int = 60) -> str:
    s = re.sub(r"[^\w.-]+", "_", name or "", flags=re.UNICODE).strip("._")
    return (s or "bez_nazwy")[:limit]


def obs_dir() -> Path:
    from config import app_data_dir
    return Path(app_data_dir()) / "obserwatorium"


def save_report(payload: dict, base: Path | None = None) -> Path:
    """Raport dnia u siebie: obserwatorium/raporty/<szpital>/<dzień>_<host>.html (ten sam dzień – nadpisany)."""
    base = base or obs_dir()
    folder = base / "raporty" / _safe(payload.get("placowka") or (payload.get("hh") or {}).get("szpital") or "")
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / ("%s_%s.html" % (payload.get("dzien") or time.strftime("%Y-%m-%d"),
                                     _safe((payload.get("maszyna") or {}).get("host") or "maszyna", 40)))
    path.write_text(payload.get("raport_html") or "", encoding="utf-8")
    old = sorted(folder.glob("*.html"))
    for p in old[:-KEEP_REPORTS]:
        try:
            p.unlink()
        except OSError:
            pass
    return path


def export_dir(base: Path | None = None) -> Path:
    """Portable: pliki stanu bazy do przeniesienia na komputer z panelem AMMS."""
    return (base or obs_dir()) / "do_przeniesienia"


def export_file(payload: dict, base: Path | None = None) -> Path:
    """Paczka dla panelu jako plik: <dzień>_<placówka>_<host>.json (ta sama maszyna tego samego dnia – nadpisana,
    jak w panelu: jedna maszyna + jeden dzień = jeden wpis). Treść = dokładnie to, co HospitalHub wysyła panelowi."""
    folder = export_dir(base)
    folder.mkdir(parents=True, exist_ok=True)
    m = payload.get("maszyna") or {}
    path = folder / ("%s_%s_%s.json" % (payload.get("dzien") or time.strftime("%Y-%m-%d"),
                                        _safe(payload.get("placowka") or "", 40), _safe(m.get("host") or "maszyna", 40)))
    tmp = path.with_suffix(".part")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    old = sorted(folder.glob("*.json"), key=lambda p: p.stat().st_mtime)
    for p in old[:-KEEP_REPORTS]:
        try:
            p.unlink()
        except OSError:
            pass
    return path


def load_file(path, now: datetime | None = None) -> dict:
    """Plik stanu bazy przyniesiony z innej maszyny: z HospitalHub Portable (``do_przeniesienia/*.json``) albo
    ``wizyty/*.panel.json`` z ręcznego ``obserwator wizyta --panel``. Sprawdzony jak wynik z maszyny (format, rozmiar,
    pola). Plikowi z maszyny brakuje tego, co dopisuje HospitalHub – dzień bierzemy z chwili pomiaru (``utworzono``)."""
    p = Path(path)
    try:
        size = p.stat().st_size
        if size > MAX_PAYLOAD:
            raise ObsError("Plik %s jest za duży (%d MB)." % (p.name, size // 2 ** 20))
        data = p.read_bytes()
    except OSError as e:
        raise ObsError("Nie mogę odczytać pliku %s: %s" % (p.name, e))
    try:
        payload = parse_payload(data)
    except ObsError as e:
        raise ObsError("%s — to nie jest plik stanu bazy: %s" % (p.name, str(e).rstrip(".")), e.details)
    if not isinstance(payload.get("maszyna"), dict) or not (payload["maszyna"].get("host") or ""):
        raise ObsError("%s — w pliku brakuje nazwy maszyny." % p.name)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(payload.get("dzien") or "")):
        when = None
        try:
            when = datetime.strptime(str(payload.get("utworzono") or "")[:19], "%Y-%m-%dT%H:%M:%S")
            when = when.replace(tzinfo=timezone.utc).astimezone()
        except ValueError:
            pass
        when = when or (now or datetime.now()).astimezone()
        payload["dzien"] = when.strftime("%Y-%m-%d")
        payload.setdefault("zebrano", when.isoformat(timespec="seconds"))
        payload.setdefault("zrodlo", {"aplikacja": "plik z maszyny", "plik": p.name})
    if not isinstance(payload.get("zrodlo"), dict):
        payload["zrodlo"] = {"aplikacja": "plik", "plik": p.name}
    return payload


def outbox_dir(base: Path | None = None) -> Path:
    return (base or obs_dir()) / "do_wyslania"


def queue(payload: dict, base: Path | None = None) -> Path:
    """Paczka czeka na panel; ta sama maszyna tego samego dnia – tylko najnowsza."""
    folder = outbox_dir(base)
    folder.mkdir(parents=True, exist_ok=True)
    m = payload.get("maszyna") or {}
    path = folder / ("%s_%s_%s.json" % (payload.get("dzien") or "dzien", _safe(m.get("host") or "", 40),
                                        _safe(m.get("agent_id") or "", 40)))
    tmp = path.with_suffix(".part")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    return path


def queued(base: Path | None = None) -> list[Path]:
    folder = outbox_dir(base)
    return sorted(folder.glob("*.json")) if folder.is_dir() else []


# ───────────────────────────────────────────── panel AMMS

def normalize_url(url: str) -> str:
    url = (url or "").strip().rstrip("/")
    if url and not re.match(r"^https?://", url, re.I):
        url = "http://" + url
    return url


def _opener(url: str):
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1"):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))  # panel na tym komputerze – bez proxy
    return urllib.request.build_opener()


def _request(url: str, key: str, data: bytes | None = None, timeout: float = 30) -> dict:
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET", headers={
        "User-Agent": "HospitalHub", "Accept": "application/json", KEY_HEADER: key or ""})
    if data is not None:
        req.add_header("Content-Type", "application/json; charset=utf-8")
    try:
        with _opener(url).open(req, timeout=timeout) as r:
            body = r.read(2 ** 20)
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read(65536).decode("utf-8")).get("blad") or ""
        except Exception:
            msg = ""
        if e.code in (401, 403):
            raise ObsError("Panel odrzucił klucz HospitalHub — sprawdź klucz w ustawieniach panelu." +
                           (" (%s)" % msg if msg else ""))
        if e.code in (404, 405):
            raise ObsError("Ten panel nie przyjmuje jeszcze wizyt z HospitalHub (brak %s)." % urllib.parse.urlsplit(url).path)
        raise ObsError("Panel zwrócił błąd %d%s." % (e.code, (": " + msg) if msg else ""))
    except (urllib.error.URLError, OSError) as e:
        raise ObsError("Panel nie odpowiada (%s): %s" % (url.split("/api/")[0], getattr(e, "reason", e)), conn=True)
    try:
        result = json.loads(body.decode("utf-8") or "{}")
    except ValueError:
        raise ObsError("Panel odpowiedział czymś, co nie jest JSON-em — czy to na pewno adres panelu AMMS?")
    if not isinstance(result, dict):
        raise ObsError("Nieoczekiwana odpowiedź panelu.")
    return result


def ping(url: str, key: str) -> dict:
    return _request(normalize_url(url) + PANEL_PING, key, timeout=8)


def send(payload: dict, url: str, key: str) -> dict:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(data) > MAX_PAYLOAD:
        raise ObsError("Paczka jest za duża dla panelu (%d MB)." % (len(data) // 2 ** 20))
    try:
        result = _request(normalize_url(url) + PANEL_POST, key, data, timeout=60)
    except ObsError as e:
        # panel, który odrzuci żądanie bez odebrania ciała (zły klucz, brak licencji), na Windows zrywa połączenie
        # w trakcie wysyłki – krótki ping powie, czy to naprawdę brak panelu, czy klucz
        if not e.conn:
            raise
        ping(url, key)
        raise
    if not result.get("ok"):
        raise ObsError("Panel nie przyjął wizyty: %s" % (result.get("blad") or "bez powodu"))
    return result


def view_url(panel_url: str, result: dict) -> str | None:
    """Adres wizyty w panelu – tylko ścieżka względna z odpowiedzi (nigdy obcy adres)."""
    path = result.get("url") or ""
    if isinstance(path, str) and path.startswith("/") and not path.startswith("//") and "\\" not in path:
        return normalize_url(panel_url) + path
    return None


def flush_queue(url: str, key: str, base: Path | None = None) -> tuple[int, int]:
    """Wysyła czekające paczki (po udanej wysyłce bieżącej). Zwraca (wysłane, zostały)."""
    sent = 0
    for path in queued(base):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            send(payload, url, key)
        except (ObsError, ValueError, OSError):
            continue
        try:
            path.unlink()
        except OSError:
            pass
        sent += 1
    return sent, len(queued(base))
