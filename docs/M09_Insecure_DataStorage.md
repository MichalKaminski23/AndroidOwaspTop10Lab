# M09 – Insecure Data Storage

## Wstęp

M09 pokazuje problem niebezpiecznego przechowywania danych w aplikacji
mobilnej. Aplikacja zapisuje dane użytkownika, token sesji oraz tajną
notatkę w pamięci urządzenia. Ćwiczenie pozwala sprawdzić, czy dane zapisane
lokalnie są dostępne w postaci jawnej, czy są odpowiednio chronione.

W module dostępne są dwa warianty aplikacji:

- `vulnerable` — zapisuje dane w zwykłym `SharedPreferences` i w zwykłym
  pliku tekstowym;
- `secure` — używa `EncryptedSharedPreferences` oraz `EncryptedFile`,
  korzystających z klucza zarządzanego przez Android Keystore.

Dane widoczne w aplikacji są przykładowe. Nie należy używać w ćwiczeniu
prawdziwych haseł, tokenów ani danych kart płatniczych.

## Cel ćwiczenia

Celem jest:

1. zapisanie przykładowych danych w pamięci aplikacji;
2. odczytanie danych z poziomu aplikacji;
3. sprawdzenie fizycznych plików zapisanych w katalogu aplikacji;
4. porównanie wariantu podatnego i bezpiecznego;
5. wyjaśnienie, dlaczego dane wrażliwe powinny być szyfrowane.

## Wymagania

- Android Studio;
- Android SDK i emulator Androida albo fizyczne urządzenie testowe;
- JDK skonfigurowane w Android Studio;
- uruchomione urządzenie widoczne przez `adb`;
- sklonowane repozytorium projektu.

Serwer API nie jest potrzebny do wykonania M09. Moduł działa lokalnie i
zapisuje dane wyłącznie w pamięci aplikacji.

## Uruchomienie krok po kroku

### 1. Uruchom urządzenie testowe

1. Otwórz projekt `client` w Android Studio.
2. Uruchom emulator w **Device Manager**.
3. Sprawdź połączenie:

   ```powershell
   adb devices
   ```

   Urządzenie powinno mieć status `device`.

### 2. Zainstaluj wariant aplikacji

W PowerShell przejdź do katalogu klienta:

```powershell
cd C:\Users\Michal\AndroidOwaspTop10Lab\client
```

Wariant podatny:

```powershell
.\gradlew.bat installVulnerableDebug
```

Wariant bezpieczny:

```powershell
.\gradlew.bat installSecureDebug
```

Można również wybrać odpowiedni wariant w panelu **Build Variants**
Android Studio i uruchomić aplikację przyciskiem **Run**.

### 3. Zapisz dane

W menu aplikacji otwórz **M09: Insecure Data Storage**. Przykładowe dane
uzupełnione w formularzu to:

- użytkownik: `admin`;
- token: `jwt_secret_token_session_998877`;
- tajna notatka: `Karta: 4111-2222-3333-4444 (CVV: 999)`.

Kliknij kolejno:

1. **Zapisz** — zapisuje dane na urządzeniu;
2. **Odczytaj** — odczytuje dane z magazynu aplikacji;
3. **Zbadaj pliki** — pokazuje ścieżki i surową zawartość plików;
4. **Wyczyść** — usuwa zapisane dane.

## Co należy zaobserwować

### Wariant `vulnerable`

Wariant podatny zapisuje:

- `username` i `token` w pliku:
  `shared_prefs/user_credentials.xml`;
- tajną notatkę w pliku:
  `files/secret_note.txt`.

Po użyciu przycisku **Zbadaj pliki** wartości powinny być widoczne jako
zwykły tekst. Oznacza to, że osoba mająca dostęp do danych aplikacji może
odczytać zapisany token i notatkę.

### Wariant `secure`

Wariant bezpieczny zapisuje:

- dane logowania w `EncryptedSharedPreferences`;
- tajną notatkę w zaszyfrowanym pliku `secret_note_secure.bin`;
- klucz szyfrujący w Android Keystore.

W tym wariancie zawartość plików nie powinna być czytelna jako zwykły tekst.
Przycisk **Odczytaj** nadal pozwala aplikacji korzystać z danych, ponieważ
aplikacja ma dostęp do klucza szyfrującego.

## Sprawdzenie przez ADB

Po zapisaniu danych można sprawdzić pliki poleceniem `run-as`. Dla wariantu
podatnego:

```powershell
adb shell "run-as pl.polsl.owasplab.vulnerable cat /data/user/0/pl.polsl.owasplab.vulnerable/shared_prefs/user_credentials.xml"
adb shell "run-as pl.polsl.owasplab.vulnerable cat /data/user/0/pl.polsl.owasplab.vulnerable/files/secret_note.txt"
```

Dla wariantu bezpiecznego:

```powershell
adb shell "run-as pl.polsl.owasplab.secure cat /data/user/0/pl.polsl.owasplab.secure/shared_prefs/user_credentials_secure.xml"
```

Wariant podatny powinien pokazać dane jawne. W wariancie bezpiecznym plik
preferencji i plik binarny nie powinny zawierać czytelnych wartości.

## Czyszczenie danych

Najpierw użyj przycisku **Wyczyść**. Możesz również wyczyścić dane aplikacji
z ustawień emulatora albo poleceniem:

```powershell
adb shell pm clear pl.polsl.owasplab.vulnerable
adb shell pm clear pl.polsl.owasplab.secure
```

Polecenie `pm clear` usuwa wszystkie dane wybranego wariantu aplikacji.
