HospitalHub Remote
==================

Wersja HospitalHub na zdalną maszynę szpitala. Bez instalacji: cały folder
można skopiować w dowolne miejsce (np. C:\Narzędzia\HospitalHubRemote).

1. W HospitalHub na swoim komputerze: Plik -> Eksportuj szpital do vaulta...
   (własne hasło pliku; pozycje admina tylko, jeśli zaznaczysz).
2. Plik .vault połóż obok HospitalHubRemote.exe (albo wskaż go przy starcie).
3. Uruchom HospitalHubRemote.exe, wybierz vault, podaj hasło pliku.

Okno: po lewej "Maszyny" (SSH, RDP, WWW, bazy, AMMS), po prawej terminal.
Po połączeniu SSH lewy panel pokazuje "Pliki" (SFTP) tej sesji.
Dwuklik / Enter = połącz, prawy klik = loginy, edycja, usuwanie.
Każda zmiana zapisuje się od razu do pliku .vault.

Stan bazy (maszyna oznaczona w vaulcie jako bazodanowa Oracle): prawy klik
-> "Stan bazy -> plik dla panelu AMMS" albo przycisk "Stan bazy" w terminalu.
Wynik trafia do pliku dane\obserwatorium\do_przeniesienia\*.json.
"Kopiuj plik" i wklej go w Eksploratorze na swoim komputerze (pulpit zdalny
przenosi pliki przez schowek), potem w HospitalHub:
Plik -> Wyślij stan bazy z pliku do panelu AMMS...

Ustawienia i crash.log: folder "dane" obok programu
(gdy folder jest tylko do odczytu: %APPDATA%\HospitalHubRemote).
Usunięcie programu = skasowanie folderu.
