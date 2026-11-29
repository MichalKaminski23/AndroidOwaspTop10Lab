# M09: Insecure Data Storage (Niezabezpieczone Przechowywanie Danych)

Dokumentacja laboratoryjna i opracowanie badawcze na potrzeby pracy magisterskiej.

---

## 1. Wprowadzenie teoretyczne i klasyfikacja OWASP

### 1.1. Definicja i ramy OWASP Mobile Top 10
Kategoria **M9: Insecure Data Storage** (według klasyfikacji **OWASP Mobile Top 10 2024**) obejmuje podatności związane z utrwalaniem wrażliwych danych użytkownika lub poświadczeń sesyjnych w pamięci urządzenia bez odpowiedniej ochrony kryptograficznej bądź w lokalizacjach dostępnych dla nieuprawnionych procesów i mechanizmów eksportu.

W standardzie **OWASP MASVS (Mobile Application Security Verification Standard)** wymagania dla tego obszaru zdefiniowano w domenie **MASVS-STORAGE**:
- **MASVS-STORAGE-1:** Poufne dane zapisywane lokalnie są chronione kryptograficznie przy użyciu kluczy zarządzanych przez sprzętowy moduł bezpieczeństwa platformy (**Android Keystore / TEE / StrongBox**).
- **MASVS-STORAGE-2:** Aplikacja zapobiega niezamierzonym wyciekom danych poprzez mechanizmy systemowe, w tym kopie zapasowe (`adb backup` / Auto Backup), pamięć podręczną, schowek oraz logi systemowe.

### 1.2. Model zagrożeń i wektory ataku
Powszechnym błędem projektowym jest założenie, że mechanizm piaskownicy systemu Android (**Application Sandbox** – izolacja UID w jądrze Linux) gwarantuje pełne bezpieczeństwo plików w `/data/data/<package_name>/`. W praktyce jawne dane mogą zostać przejęte poprzez:
1. **Nieautoryzowane kopie zapasowe (`adb backup` / Cloud Backup):** Pozostawienie atrybutu `android:allowBackup="true"` oraz zezwalających reguł ekstrakcji pozwala wyciągnąć pełną zawartość katalogów `shared_prefs/` i `files/` przez USB bez uprawnień roota.
2. **Dostęp z uprawnieniami roota lub luki LPE:** Na urządzeniach z odblokowanym dostępem administracyjnym (Magisk/KernelSU) lub przy fizycznym przejęciu telefonu napastnik odczytuje bezpośrednio pliki XML, bazy SQLite i pliki tekstowe z partycji `/data`.
3. **Narzędzia deweloperskie i tryb debugowania (`run-as`):** W kompilacjach `debug` (lub przy omyłkowo pozostawionej fladze `android:debuggable="true"`) polecenie `adb shell run-as` daje natychmiastowy odczyt prywatnego katalogu aplikacji.
4. **Pamięć współdzielona i zewnętrzna:** Zapisywanie wrażliwych danych poza prywatnym magazynem aplikacji wystawia je na odczyt przez inne aplikacje z dostępem do pamięci masowej.

Konsekwencją podatności M9 jest przejęcie tokenów sesyjnych (`JWT`/`Bearer`), wyciek danych kart płatniczych, kradzież tożsamości oraz naruszenie wymogów ochrony danych osobowych.

---

## 2. Architektura laboratorium i implementacja

Moduł M9 działa w pełni lokalnie na urządzeniu (bez endpointów backendowych) i zestawia ze sobą dwa warianty implementacji interfejsu `DataStorageClient` w aktywności `M9DataStorageActivity`.

```
                  +--------------------------------------------------+
                  |           M9DataStorageActivity (UI)             |
                  |                                                  |
                  |  [Pola wejściowe]                                |
                  |    - Użytkownik (domyślnie: admin)               |
                  |    - Token sesji / hasło (jwt_secret_token...)   |
                  |    - Tajne dane w pliku (Karta: 4111-2222-...)   |
                  |                                                  |
                  |  [Akcje: 1. Zapisz / 2. Odczytaj / 3. Zbadaj pliki |
                  |          4. Wyczyść / 5. Audyt M9]                 |
                  +--------------------------------------------------+
                                           │
                          Interfejs: DataStorageClient
                                           │
              ┌────────────────────────────┴────────────────────────────┐
              ▼                                                         ▼
+────────────────────────────────────+       +──────────────────────────────────────────────+
|       Wariant VULNERABLE           |       |       Wariant SECURE                         |
|                                    |       |                                              |
| 1. SharedPreferences:              |       | 1. EncryptedSharedPreferences:               |
|    Plik: user_credentials.xml      |       |    Plik: user_credentials_secure.xml         |
|    Format: JAWNY XML               |       |    Klucze: AES-256-SIV / Wartości: AES-256-GCM|
|                                    |       |                                              |
| 2. Pamięć wewnętrzna (filesDir):   |       | 2. EncryptedFile (filesDir):                 |
|    Plik: secret_note.txt           |       |    Plik: secret_note_secure.bin              |
|    Format: CZYSTY TEKST UTF-8      |       |    Szyfr: AES-256-GCM-HKDF-4KB               |
|                                    |       |                                              |
| 3. AndroidManifest.xml:            |       | 3. Android Keystore + Manifest:              |
|    android:allowBackup="true"      |       |    MasterKey (AES-256-GCM w TEE/StrongBox)   |
|    dataExtractionRules (D2D+Cloud) |       |    android:allowBackup="false"               |
|    -> pełny wyciek przez adb backup|       |    -> blokada ekstrakcji / wyłącznie szyfrogram|
+────────────────────────────────────+       +──────────────────────────────────────────────+
```

### 2.1. Wariant podatny (`vulnerable`)
Zaimplementowany w klasie `VulnerableDataStorageClient` (`app/src/vulnerable/java/pl/polsl/owasplab/m9_datastorage/DataStorageClientFactory.kt`) oraz manifeście `app/src/vulnerable/AndroidManifest.xml`:
- **Zezwolenie na kopię zapasową w manifeście:**
  ```xml
  <application
      android:allowBackup="true"
      android:dataExtractionRules="@xml/data_extraction_rules"
      android:fullBackupContent="@xml/backup_rules" />
  ```
- **Jawny zapis w `SharedPreferences` (`user_credentials.xml`):**
  ```kotlin
  val prefs = context.getSharedPreferences("user_credentials", Context.MODE_PRIVATE)
  prefs.edit(commit = true) {
      putString("username", data.username).putString("token", data.token)
  }
  ```
- **Jawny plik w `filesDir` (`secret_note.txt`):** `File(context.filesDir, "secret_note.txt").writeText(data.secretNote, Charsets.UTF_8)`.

### 2.2. Wariant bezpieczny (`secure`)
Zaimplementowany w klasie `SecureDataStorageClient` (`app/src/secure/java/pl/polsl/owasplab/m9_datastorage/DataStorageClientFactory.kt`) oraz manifeście `app/src/secure/AndroidManifest.xml`:
- **Blokada kopii zapasowych:** `android:allowBackup="false"` w manifeście `secure`.
- **Sprzętowy klucz główny w Android Keystore:**
  ```kotlin
  val masterKey = MasterKey.Builder(context)
      .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
      .build()
  ```
- **`EncryptedSharedPreferences` (`user_credentials_secure.xml`):**
  Nazwy kluczy szyfrowane deterministycznie algorytmem **`AES-256-SIV`** (umożliwia wyszukiwanie bez ujawniania nazw), a wartości szyfrowane uwierzytelnionym algorytmem **`AES-256-GCM`**.
- **`EncryptedFile` (`secret_note_secure.bin`):**
  Strumieniowe szyfrowanie blokowe **`AES-256-GCM-HKDF-4KB`** z 16-bajtowym nagłówkiem *salt* oraz tagiem integralności GMAC.

### 2.3. Mechanizm kopii zapasowych, Google Tink i status deprecacji (aspekty badawcze)
1. **Reguły `data_extraction_rules.xml` vs `backup_rules.xml`:** Android 6–11 używa `fullBackupContent` (`backup_rules.xml`), natomiast Android 12+ wymaga `dataExtractionRules` z osobnymi sekcjami `<cloud-backup>` i `<device-transfer>` (D2D). Ponieważ na Androidzie 12+ `adb backup` mapuje się na transfer D2D, w wariancie `vulnerable` uwzględniono `<device-transfer>`, aby demonstrować realną ekstrakcję; w wariancie `secure` zastosowano regułę *Fail-Safe* (`allowBackup="false"`).
2. **Wpisy `__keyset__` po wykonaniu `clear()` (Google Tink):** Biblioteka `androidx.security.crypto` jest nakładką na **Google Tink**. Po kliknięciu `4. Wyczyść` (`securePrefs.edit { clear() }`) wszystkie dane użytkownika są usuwane (`securePrefs.all.size == 0`), ale w pliku XML pozostają zaszyfrowane `MasterKey` metadane kluczy Tink (`__androidx_security_crypto_encrypted_prefs_key_keyset__` i `..._value_keyset__`), co nie stanowi wycieku danych.
3. **Deprecacja `androidx.security.crypto` (`1.1.0`):** Google oznaczyło klasy `MasterKey`, `EncryptedSharedPreferences` i `EncryptedFile` adnotacją `@Deprecated` ze względu na problemy z synchronizacją keysetów XML przy przywracaniu kopii zapasowych (stąd `@file:Suppress("DEPRECATION")` w `SecureDataStorageClient`). W nowych systemach produkcyjnych zaleca się **Jetpack DataStore + Google Tink** lub bezpośrednie `javax.crypto.Cipher` z `AndroidKeyStore`.

### 2.4. Zestawienie miejsc w kodzie (porównanie `vulnerable` vs `secure`)

| Aspekt / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Warstwa wspólna / Narzędzia |
| :--- | :--- | :--- | :--- |
| **Polityka kopii zapasowych w manifeście** | `app/src/vulnerable/AndroidManifest.xml` (linie 6–10): `android:allowBackup="true"` + `dataExtractionRules` + `fullBackupContent` | `app/src/secure/AndroidManifest.xml` (linie 6–10): `android:allowBackup="false"` | `app/src/main/res/xml/data_extraction_rules.xml` (linie 1–11, sekcja `<device-transfer>`) i `backup_rules.xml` (linie 1–5) |
| **Magazyn `SharedPreferences`** | `app/src/vulnerable/.../DataStorageClientFactory.kt` (linie 21–26): `getSharedPreferences("user_credentials", ...)` -> jawny XML | `app/src/secure/.../DataStorageClientFactory.kt` (linie 28–42, 44–49): `MasterKey` + `EncryptedSharedPreferences` (`AES256_SIV` / `AES256_GCM`) | Interfejs `DataStorageClient` (`app/src/main/.../m9_datastorage/DataStorageClient.kt`) |
| **Zapis plików w `filesDir`** | `DataStorageClientFactory.kt` (`vulnerable`, linie 28–29, 37–38): `File(..., "secret_note.txt").writeText(...)` | `DataStorageClientFactory.kt` (`secure`, linie 55–64, 74–83): `EncryptedFile` (`AES256_GCM_HKDF_4KB` -> `secret_note_secure.bin`) | `M9DataStorageActivity.kt` (przyciski `1. Zapisz`..`5. Audyt M9`, linie 30–167) |
| **Inspekcja dysku, Audyt M9 i backup** | `DataStorageClientFactory.kt` (`vulnerable`, linie 57–142): zrzut jawnego XML/TXT (`PODATNOŚĆ M9`) oraz `auditStorageSecurity()` (`FLAG_ALLOW_BACKUP`, brak Keystore) | `DataStorageClientFactory.kt` (`secure`, linie 107–200): weryfikacja `securePrefs.all.size` (wyjaśnienie `__keyset__`), hex `.bin` oraz `auditStorageSecurity()` (`AndroidKeyStore`) | Skrypt `artifacts/M09_backup_extractor.py` (parsowanie `.ab`, dekompresja `zlib`, podgląd i `BackupManagerService`) |

---

## 3. Wykorzystane narzędzia badawcze i ich rola

| Narzędzie | Typ / Rola | Zastosowanie w module M9 |
| :--- | :--- | :--- |
| **Android Debug Bridge (`adb`)** | CLI / Diagnostyka Android | Inspekcja plików przez `adb shell run-as`, tworzenie kopii (`adb backup`) oraz kontrola `BackupManagerService` w `adb logcat`. |
| **Python (`M09_backup_extractor.py`)** | Skrypt automatyzacji M09 | Wykonanie `adb backup -noapk`, parsowanie 4-liniowego nagłówka `.ab`, dekompresja `zlib`, bezpieczne rozpakowanie `tar` i podgląd plików/hex. |
| **Moduł `StorageDump` w UI** | Wbudowana inspekcja dysku | Podgląd surowej zawartości `shared_prefs` i `filesDir` (wraz ze zrzutem hex `.bin`) bezpośrednio w konsoli aplikacji. |
| **PowerShell (`Format-Hex`)** | Analiza binarna | Weryfikacja nieczytelności zaszyfrowanego pliku `secret_note_secure.bin` po stronie komputera atakującego. |

---

## 4. Procedura testowa i scenariusze laboratoryjne krok po kroku

### Krok 1: Instalacja obu wariantów APK
```powershell
cd C:\Users\Michal\AndroidOwaspTop10Lab\client
.\gradlew.bat installVulnerableDebug installSecureDebug
```

---

### Krok 2: Scenariusz A – Zapis, inspekcja jawnych danych i Audyt M9 (`vulnerable`)
1. Uruchom aplikację **OWASP Vuln** i otwórz kafelek **M9: Insecure Data Storage**.
2. Pozostaw domyślne dane (`admin`, `jwt_secret_token_session_998877`, `Karta: 4111-2222-3333-4444 (CVV: 999)`) i kliknij kolejno **1. Zapisz**, **2. Odczytaj**, **3. Zbadaj pliki** oraz **5. Audyt M9**.
3. **Obserwacja w konsoli i w ADB:**
   - Aplikacja zgłasza **`PODATNOŚĆ M9`**, wyświetla jawny plik XML oraz notatkę tekstową, a **5. Audyt M9** wykazuje 4 podatności (w tym `FLAG_ALLOW_BACKUP=true` i brak klucza w Android Keystore).
   - Równoważna weryfikacja z terminala:
     ```powershell
     adb shell "run-as pl.polsl.owasplab.vulnerable cat /data/user/0/pl.polsl.owasplab.vulnerable/shared_prefs/user_credentials.xml"
     adb shell "run-as pl.polsl.owasplab.vulnerable cat /data/user/0/pl.polsl.owasplab.vulnerable/files/secret_note.txt"
     ```
     *Oczekiwany wynik:* Widoczne tagi `<string name="token">jwt_secret_token_session_998877</string>` oraz jawny numer karty z pliku `secret_note.txt`.

---

### Krok 3: Scenariusz B – Ekstrakcja danych przez `adb backup` (`M09_backup_extractor.py`)
1. Upewnij się, że w **OWASP Vuln** dane są zapisane (**1. Zapisz**).
2. Uruchom skrypt ekstrakcji z katalogu `artifacts/`:
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\artifacts
   python M09_backup_extractor.py vulnerable
   ```
3. Na ekranie emulatora zatwierdź systemowy monit **Utwórz kopię zapasową moich danych** (bez wpisywania hasła).
4. **Obserwacja:** Skrypt zapisuje `artifacts/M09_backups/backup_vulnerable.ab`, dekompresuje archiwum do `extracted_vulnerable/apps/pl.polsl.owasplab.vulnerable/` i wyświetla w terminalu jawny login, token JWT z `sp/user_credentials.xml` oraz notatkę o karcie płatniczej z `f/secret_note.txt`.

---

### Krok 4: Scenariusz C – Weryfikacja wariantu bezpiecznego (`secure`) i analiza pliku `.bin`
1. Uruchom aplikację **OWASP Sec** (`pl.polsl.owasplab.secure`), przejdź do modułu **M9: Insecure Data Storage** i zapisz te same dane (**1. Zapisz** -> **3. Zbadaj pliki** -> **5. Audyt M9**).
2. **Obserwacja zapisu szyfrowanego i Audytu M9:**
   - W pliku `user_credentials_secure.xml` zarówno nazwy kluczy (`AES-256-SIV`), jak i wartości (`AES-256-GCM`) są nieczytelnymi ciągami Base64.
   - Plik `secret_note_secure.bin` (93 bajty) prezentowany jest jako surowy szyfrogram heksadecymalny.
   - **5. Audyt M9** potwierdza `FLAG_ALLOW_BACKUP=false`, aktywne szyfrowanie plików oraz obecność klucza głównego w **Android Keystore** (`w_keystore=true`).
3. **Test czyszczenia (`4. Wyczyść`):**
   - Kliknij **4. Wyczyść**, a następnie **3. Zbadaj pliki**.
   - Konsola potwierdza `[STATUS: CZYSTO - Liczba kluczy użytkownika: 0]` i wyjaśnia obecność wewnętrznych metadanych `__keyset__` biblioteki Google Tink.
4. **Zapisz dane ponownie (`1. Zapisz`) i przetestuj zachowanie kopii zapasowej w wariancie `secure`:**
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\artifacts
   python M09_backup_extractor.py secure
   ```
   - **Obserwacja (różnica `debug` vs `release` i brak `MasterKey`):** W kompilacji produkcyjnej (`release`, `debuggable="false"`) `BackupManagerService` odrzuca operację komunikatem `Package ... does not allow backup, skipping`. W trybie `debug` narzędzie `adb backup` uruchamia agenta deweloperskiego, jednak w wyekstrahowanym archiwum znajdują się wyłącznie zaszyfrowane pliki, a sprzętowy klucz `MasterKey` z **Android Keystore (TEE/StrongBox)** nigdy nie opuszcza urządzenia.
5. **Próba odczytu pliku `.bin` poza urządzeniem:**
   ```powershell
   Format-Hex .\M09_backups\extracted_secure\apps\pl.polsl.owasplab.secure\f\secret_note_secure.bin
   ```
   *Oczekiwany wynik:* Wyłącznie losowo wyglądające bajty szyfrogramu `AES256_GCM_HKDF_4KB` niemożliwe do odszyfrowania bez sprzętowego modułu kryptograficznego konkretnego urządzenia.

---

## 5. Wyniki eksperymentów i analiza porównawcza

| Cecha / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Wymóg OWASP MASVS |
| :--- | :--- | :--- | :--- |
| **Magazyn preferencji** | Zwykłe `SharedPreferences` (`user_credentials.xml`) | `EncryptedSharedPreferences` (`user_credentials_secure.xml`) | MASVS-STORAGE-1 |
| **Ochrona kluczy i wartości XML** | Brak (jawny tekst XML) | Klucze `AES-256-SIV`, wartości `AES-256-GCM` | MASVS-STORAGE-1 |
| **Zapis plików w `filesDir`** | Zwykły plik UTF-8 (`secret_note.txt`) | `EncryptedFile` (`AES256_GCM_HKDF_4KB` -> `.bin`) | MASVS-STORAGE-1 |
| **Zarządzanie kluczem głównym** | Brak kluczy kryptograficznych | Sprzętowy `MasterKey` w **Android Keystore (TEE/StrongBox)** | MASVS-STORAGE-1 |
| **Flaga `android:allowBackup`** | `true` (+ zezwolenie D2D i Cloud w XML) | `false` (całkowita blokada w `release`) | MASVS-STORAGE-2 |
| **Odporność na `adb backup`** | **Brak** (pełny wyciek danych bez roota) | **Pełna** (blokada w `release`; w `debug` brak `MasterKey`) | MASVS-STORAGE-2 |
| **Odporność na inspekcję `run-as` / Root** | **Brak** (natychmiastowy odczyt jawnych danych) | **Pełna** (wyłącznie szyfrogram + metadane keysetów) | MASVS-STORAGE-1 |

---

## 6. Środki zaradcze (Remediation & Defense in Depth)

1. **Szyfrowanie wspierane przez Android Keystore:**
   Wszystkie wrażliwe tokeny, preferencje i pliki powinny być szyfrowane z użyciem klucza głównego wygenerowanego w sprzętowym module **Android Keystore** (poprzez `EncryptedSharedPreferences`/`EncryptedFile` lub nowoczesną migrację do **Jetpack DataStore + Google Tink**).
2. **Wyłączenie lub rygorystyczne ograniczenie kopii zapasowych:**
   W aplikacjach obsługujących dane finansowe, medyczne lub uwierzytelniające należy ustawić `android:allowBackup="false"`. Jeśli kopia w chmurze jest wymagana biznesowo, pliki z sekretami należy jawnie wykluczyć (`<exclude>`) zarówno w `data_extraction_rules.xml` (`<cloud-backup>` oraz `<device-transfer>`), jak i w `backup_rules.xml`.
3. **Szyfrowanie relacyjnych baz danych:**
   W przypadku przechowywania danych strukturalnych w SQLite/Room zaleca się stosowanie **SQLCipher**, który szyfruje całą bazę 256-bitowym kluczem AES chronionym w Keystore.
4. **Minimalizacja danych i higiena pamięci RAM:**
   Należy przechowywać lokalnie wyłącznie absolutnie niezbędne tokeny o krótkim czasie życia, a poświadczenia w pamięci operacyjnej trzymać w zerowanych po użyciu tablicach `CharArray` zamiast niemutowalnych obiektów `String`.

---

## 7. Wnioski do pracy magisterskiej

1. **Niewystarczalność piaskownicy systemowej:** Izolacja procesów Linux UID chroni dane wyłącznie przed innymi standardowymi aplikacjami, lecz nie zabezpiecza przed fizycznym przejęciem urządzenia, dostępem root ani ekstrakcją przez `adb backup`.
2. **Krytyczny wpływ konfiguracji kopii zapasowych:** Pozostawienie `allowBackup="true"` z domyślnymi lub zezwalającymi regułami `data_extraction_rules.xml` umożliwia całkowity wyciek danych bez modyfikacji systemu i bez uprawnień roota.
3. **Sprzętowa izolacja klucza jako fundament bezpieczeństwa:** Zastosowanie **Android Keystore** sprawia, że nawet pełna ekstrakcja zaszyfrowanych plików z partycji `/data` nie pozwala napastnikowi na ich odszyfrowanie poza oryginalnym procesorem kryptograficznym urządzenia.

---

## 8. Ściąga poleceń do szybkiego kopiowania (PowerShell)

```powershell
# 1. Budowa i instalacja obu wariantów na emulatorze
cd C:\Users\Michal\AndroidOwaspTop10Lab\client
.\gradlew.bat installVulnerableDebug installSecureDebug

# 2. Podgląd surowych plików na urządzeniu (wariant vulnerable)
adb shell "run-as pl.polsl.owasplab.vulnerable cat /data/user/0/pl.polsl.owasplab.vulnerable/shared_prefs/user_credentials.xml"
adb shell "run-as pl.polsl.owasplab.vulnerable cat /data/user/0/pl.polsl.owasplab.vulnerable/files/secret_note.txt"

# 3. Podgląd zaszyfrowanych plików na urządzeniu (wariant secure)
adb shell "run-as pl.polsl.owasplab.secure cat /data/user/0/pl.polsl.owasplab.secure/shared_prefs/user_credentials_secure.xml"
adb shell "run-as pl.polsl.owasplab.secure od -tx1 /data/user/0/pl.polsl.owasplab.secure/files/secret_note_secure.bin"

# 4. Pełna ekstrakcja i rozpakowanie kopii zapasowej (M09_backup_extractor.py)
cd C:\Users\Michal\AndroidOwaspTop10Lab\artifacts
python M09_backup_extractor.py vulnerable
python M09_backup_extractor.py secure

# 5. Rozpakowanie istniejącego pliku .ab (opcjonalnie)
python M09_backup_extractor.py M09_backups\backup_vulnerable.ab

# 6. Inspekcja logów BackupManagerService oraz podgląd hex pliku .bin
adb logcat -d -s BackupManagerService
Format-Hex C:\Users\Michal\AndroidOwaspTop10Lab\artifacts\M09_backups\extracted_secure\apps\pl.polsl.owasplab.secure\f\secret_note_secure.bin
```
