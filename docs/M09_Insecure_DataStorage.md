# M09: Insecure Data Storage (Niezabezpieczone Przechowywanie Danych)

Dokumentacja laboratoryjna i opracowanie badawcze na potrzeby pracy magisterskiej.

---

## 1. Wprowadzenie teoretyczne i klasyfikacja OWASP

### 1.1. Definicja i ramy OWASP Mobile Top 10
Kategoria **M9: Insecure Data Storage** (według oficjalnej taksonomii **OWASP Mobile Top 10 2024**) odnosi się do sytuacji, w których wrażliwe dane użytkownika lub systemu są utrwalane w pamięci urządzenia mobilnego w sposób niezaszyfrowany, ze słabym szyfrowaniem lub w lokalizacjach dostępnych dla innych procesów i użytkowników.

Zgodnie ze standardem weryfikacji bezpieczeństwa **OWASP MASVS (Mobile Application Security Verification Standard)**, zagadnienia te reguluje domena **MASVS-STORAGE**:
- **MASVS-STORAGE-1:** Poufne dane aplikacji są chronione kryptograficznie z wykorzystaniem mechanizmów platformy powiązanych ze sprzętowym modułem bezpieczeństwa (Android Keystore / TEE / StrongBox).
- **MASVS-STORAGE-2:** Aplikacja zapobiega niezamierzonym wyciekom danych przez mechanizmy systemowe (np. pliki pamięci podręcznej, logi diagnostyczne Logcat, schowek systemowy, migawki ekranu w menedżerze zadań oraz kopie zapasowe).

### 1.2. Model zagrożeń i wektory ataku
Powszechnym mitem wśród programistów Androida jest przekonanie, że wbudowany mechanizm piaskownicy (**Application Sandbox** – izolacja oparta na unikalnych identyfikatorach użytkownika UID w jądrze Linux) stanowi wystarczającą ochronę danych lokalnych. W rzeczywistości dane przechowywane w postaci jawnej mogą zostać skompromitowane w wielu scenariuszach:
1. **Fizyczny dostęp do urządzenia / Kradzież lub zgubienie telefonu:** Atakujący posiadający dostęp fizyczny może wykorzystać luki w bootloaderze lub porty serwisowe w celu bezpośredniego odczytu partycji `/data`.
2. **Urządzenia ze zmodyfikowanymi uprawnieniami (Rooted devices):** Użytkownicy celowo modyfikujący system (np. za pomocą Magisk/KernelSU) lub złośliwe oprogramowanie eskalujące uprawnienia (**Local Privilege Escalation - LPE**) uzyskują nieograniczony dostęp do katalogów `/data/data/<package_name>/` wszystkich zainstalowanych aplikacji.
3. **Nieautoryzowane kopie zapasowe (Adb Backup & Cloud Backup):** Domyślna konfiguracja `android:allowBackup="true"` w pliku manifestu pozwala na wyciągnięcie pełnego drzewa plików aplikacji na komputer za pomocą polecenia `adb backup` bez konieczności posiadania uprawnień roota.
4. **Zewnętrzne nośniki i współdzielona pamięć:** Zapisywanie danych na karcie SD lub w przestrzeni `getExternalFilesDir()` naraża dane na odczyt przez dowolną inną aplikację posiadającą uprawnienie dostępu do pamięci masowej.

Konsekwencją podatności M9 jest kradzież tożsamości, przejęcie aktywnych sesji (poprzez wyciągnięcie tokenów JWT/OAuth), ujawnienie danych kart płatniczych oraz naruszenie przepisów o ochronie danych osobowych (RODO/GDPR).

---

## 2. Architektura laboratorium i implementacja

Moduł M9 został zaimplementowany w architekturze wielowariantowej (*Product Flavors*), prezentując dwa diametralnie różne podejścia do utrwalania informacji w pamięci wewnętrznej Androida.

```
                  +----------------------------------------------+
                  |         M9DataStorageActivity (UI)           |
                  |                                              |
                  |  [Pola wejściowe]                            |
                  |    - Użytkownik (np. admin)                  |
                  |    - Token sesji (np. jwt_secret_token...)   |
                  |    - Poufna notatka (np. Karta: 4111...)     |
                  |                                              |
                  |  [Akcje: Zapisz / Odczytaj / Zbadaj / Wyczyść]
                  +----------------------------------------------+
                                         │
                        Interfejs: DataStorageClient
                                         │
             ┌───────────────────────────┴───────────────────────────┐
             ▼                                                       ▼
+──────────────────────────────+           +──────────────────────────────────────────────+
|   Wariant VULNERABLE         |           |   Wariant SECURE                             |
|                              |           |                                              |
| 1. SharedPreferences         |           | 1. EncryptedSharedPreferences                |
|    Plik: user_credentials.xml|           |    Klucze: AES-256-SIV                       |
|    Format: JAWNY XML         |           |    Wartości: AES-256-GCM                     |
|                              |           |    Plik: user_credentials_secure.xml         |
| 2. Pamięć wewnętrzna         |           |                                              |
|    Plik: secret_note.txt     |           | 2. EncryptedFile                             |
|    Format: CZYSTY TEKST UTF-8|           |    Szyfr: AES-256-GCM-HKDF-4KB               |
|                              |           |    Plik: secret_note_secure.bin              |
|                              |           |                                              |
| 3. AndroidManifest.xml       |           | 3. Android Keystore                          |
|    android:allowBackup="true"|           |    Sprzętowy klucz MasterKey (AES-256)       |
|    dataExtractionRules       |           |                                              |
|    fullBackupContent         |           | 4. AndroidManifest.xml                       |
|    (wyciek przez adb backup) |           |    android:allowBackup="false"               |
|                              |           |    (bezwzględna blokada ekstrakcji)          |
+──────────────────────────────+           +──────────────────────────────────────────────+
```

### 2.1. Wariant podatny (`vulnerable`)
Zaimplementowany w klasie `VulnerableDataStorageClient` w pliku `app/src/vulnerable/java/pl/polsl/owasplab/m9_datastorage/DataStorageClientFactory.kt` oraz w manifeście `app/src/vulnerable/AndroidManifest.xml`:
1. **Konfiguracja manifestu (`android:allowBackup="true"`):**
   ```xml
   <!-- M5: usesCleartextTraffic="true" pozwala na nieszyfrowany ruch HTTP -->
   <!-- M9: allowBackup="true" pozwala na ekstrakcję danych przez 'adb backup' -->
   <application
       android:allowBackup="true"
       android:dataExtractionRules="@xml/data_extraction_rules"
       android:fullBackupContent="@xml/backup_rules"
       android:networkSecurityConfig="@xml/network_security_config"
       android:usesCleartextTraffic="true" />
   ```
   Włączenie kopii zapasowej pozwala każdemu użytkownikowi z włączonym debugowaniem USB na pobranie całej zawartości pamięci aplikacji bez konieczności posiadania uprawnień roota.
2. **SharedPreferences (XML):**
   ```kotlin
   val prefs = context.getSharedPreferences("user_credentials", Context.MODE_PRIVATE)
   prefs.edit(commit = true) {
       putString("username", data.username)
       putString("token", data.token)
   }
   ```
   Dane zapisywane są w katalogu `/data/data/pl.polsl.owasplab.vulnerable/shared_prefs/user_credentials.xml`. Plik ten ma standardową strukturę XML, a klucze i wartości przechowywane są w postaci czystego tekstu.
3. **Plik wewnętrzny:**
   ```kotlin
   val file = File(context.filesDir, "secret_note.txt")
   file.writeText(data.secretNote, Charsets.UTF_8)
   ```
   Plik tworzony jest bezpośrednio w katalogu `/data/data/pl.polsl.owasplab.vulnerable/files/secret_note.txt` bez jakiegokolwiek mechanizmu maskowania czy szyfrowania.

### 2.2. Wariant bezpieczny (`secure`)
Zaimplementowany w klasie `SecureDataStorageClient` w pliku `app/src/secure/java/pl/polsl/owasplab/m9_datastorage/DataStorageClientFactory.kt` oraz w manifeście `app/src/secure/AndroidManifest.xml`:
1. **Blokada kopii zapasowej w manifeście (`android:allowBackup="false"`):**
   ```xml
   <!-- M5: usesCleartextTraffic="false" wymusza szyfrowanie TLS i blokuje HTTP -->
   <!-- M9: allowBackup="false" blokuje ekstrakcję danych przez 'adb backup' -->
   <application
       android:allowBackup="false"
       android:networkSecurityConfig="@xml/network_security_config"
       android:usesCleartextTraffic="false" />
   ```
   Wariant bezpieczny bezwzględnie blokuje ekstrakcję danych przez polecenie `adb backup` oraz wyklucza aplikację z automatycznego backupu do chmury Google.
2. **Zarządzanie kluczami przez Android Keystore:**
   Klucz główny generowany jest i przechowywany w sprzętowo chronionym magazynie Android Keystore (w układzie TEE lub module StrongBox):
   ```kotlin
   val masterKey = MasterKey.Builder(context)
       .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
       .build()
   ```
3. **EncryptedSharedPreferences:**
   Do szyfrowania preferencji wykorzystywana jest biblioteka `androidx.security:security-crypto`:
   ```kotlin
   val securePrefs = EncryptedSharedPreferences.create(
       context,
       "user_credentials_secure",
       masterKey,
       EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
       EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
   )
   ```
   - **Klucze preferencji (nazwy właściwości):** Szyfrowane deterministycznym szyfrem `AES-256-SIV` (*Synthetic Initialization Vector*). Pozwala to na stabilne wyszukiwanie klucza w mapie bez ujawniania jego rzeczywistej nazwy.
   - **Wartości preferencji:** Szyfrowane uwierzytelnionym szyfrem `AES-256-GCM` (*Galois/Counter Mode*), który gwarantuje zarówno poufność, jak i integralność danych (odporność na manipulacje bajtami).
4. **EncryptedFile:**
   Do bezpiecznego zapisu plików na dysku stosowany jest mechanizm strumieniowego szyfrowania blokowego:
   ```kotlin
   val encryptedFile = EncryptedFile.Builder(
       context,
       file,
       masterKey,
       EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
   ).build()
   ```

---

### 2.3. Rola reguł `data_extraction_rules.xml` oraz `backup_rules.xml`

W systemie Android mechanizm kopii zapasowych przeszedł istotną ewolucję architektoniczną:

| Właściwość / Plik reguł | Wersje Androida | Przeznaczenie |
| :--- | :--- | :--- |
| **`fullBackupContent` (`backup_rules.xml`)** | Android 6.0 – 11 (API 23–30) | Starszy system Auto Backup. Definiuje reguły `<include>` / `<exclude>` dla całego procesu tworzenia kopii. |
| **`dataExtractionRules` (`data_extraction_rules.xml`)** | Android 12+ (API 31+) | Nowoczesny, granularny system separujący kopię do chmury (`<cloud-backup>`) od bezpośredniego transferu z urządzenia na urządzenie (`<device-transfer>`, np. kablem USB lub przez Wi-Fi Direct). |

#### Dlaczego w kodzie projektu pliki `data_extraction_rules.xml` i `backup_rules.xml` pozostały domyślne (nieskonfigurowane)?
Jest to **świadoma decyzja architektoniczna i dydaktyczna**, która precyzyjnie ilustruje przyczyny powstawania podatności w realnych projektach komercyjnych:

1. **Wariant `vulnerable` (Odzwierciedlenie błędu ludzkiego deweloperów):**
   Podczas tworzenia nowego projektu w środowisku Android Studio, kreator automatycznie generuje domyślne pliki `data_extraction_rules.xml` i `backup_rules.xml` z zakomentowanymi przykładami (znaczniki `TODO`). 
   Wielu programistów nie konfiguruje tych reguł, pozostawiając je puste i ustawiając `android:allowBackup="true"`.
   **Skutek domyślnej konfiguracji w Androidzie:** Jeśli pliki reguł nie zawierają żadnych dyrektyw `<exclude>`, system operacyjny przyjmuje zasadę: **"kopiuj wszystko"**. Wszystkie bazy danych, pliki SharedPreferences oraz katalog `files/` trafiają bez żadnej filtracji do kopii zapasowej. Wariant `vulnerable` ma za zadanie zademonstrować ten powszechny scenariusz zaniechania.

2. **Wariant `secure` (Zasada Fail-Safe / Zero Trust):**
   W wariancie bezpiecznym zastosowano flagę `android:allowBackup="false"`.
   Zgodnie ze specyfikacją platformy Android, flaga `android:allowBackup="false"` stanowi **nadrzędny wyłącznik (Kill-Switch)**. Gdy jest ona ustawiona na `false`, system Android **całkowicie ignoruje** pliki `data_extraction_rules.xml` oraz `backup_rules.xml` – żadna kopia (ani chmurowa, ani lokalna, ani przez `adb backup`) nie jest dozwolona. Definiowanie szczegółowych reguł wykluczeń w wariancie `secure` byłoby kodem martwym i mylącym.

3. **Kiedy reguły XML są wdrażane w aplikacjach komercyjnych?**
   Szczegółowa konfiguracja reguł `<exclude>` (jak pokazano w sekcji 6 *Remediation*) jest wymagana **wyłącznie wtedy**, gdy aplikacja biznesowo *musi* wspierać kopię zapasową (np. w celu zachowania preferencji interfejsu czy lokalnych stanów koszyka po zmianie telefonu przez użytkownika). Wówczas włącza się `allowBackup="true"`, ale pliki zawierające tokeny, klucze i bazy danych są w regułach jawnie wykluczane. Dla aplikacji bankowych i medycznych najlepszą praktyką pozostaje bezwzględne `allowBackup="false"`.

---

### 2.4. Zachowanie `EncryptedSharedPreferences` po wyczyszczeniu danych (Metadane Google Tink)

W trakcie testów laboratoryjnych po kliknięciu przycisku **Wyczyść** (`securePrefs.edit { clear() }`) i ponownym zbadaniu dysku (**Zbadaj pliki**) zaobserwowano, że plik `user_credentials_secure.xml` nadal istnieje i zawiera wpisy:
- `__androidx_security_crypto_encrypted_prefs_key_keyset__`
- `__androidx_security_crypto_encrypted_prefs_value_keyset__`

#### Wyjaśnienie mechanizmu na potrzeby pracy magisterskiej:
1. **Architektura Google Tink:** Biblioteka `androidx.security.crypto` jest nakładką na bibliotekę kryptograficzną **Google Tink**. Tink generuje wewnętrzne zestawy kluczy szyfrujących (*keysets*) dla nazw kluczy i dla wartości, a same zestawy kluczy szyfruje sprzętowym kluczem `MasterKey` z Android Keystore.
2. **Dlaczego `clear()` nie usuwa keysetów?** Metoda `clear()` czyści mapę par klucz-wartość wprowadzonych przez użytkownika/programistę. Tink celowo pozostawia metadane keysetów w pliku XML, aby nie było konieczności re-inicjalizacji nowego zestawu kluczy i ponownego kosztownego odwoływania się do sprzętowego Keystore przy kolejnym zapisie.
3. **Brak zagrożenia bezpieczeństwa:** Pozostawione wpisy `__keyset__` **nie zawierają żadnych danych użytkownika** (ani loginu, ani tokenu). Są to wyłącznie wewnętrzne parametry kryptograficzne same w sobie zaszyfrowane kluczem głównym urządzenia.
4. **Wbudowana diagnostyka w aplikacji:** Nasza klasa `SecureDataStorageClient` w metodzie `getStorageDump()` weryfikuje liczbę właściwych kluczy użytkownika (`securePrefs.all.size`). Jeśli wynosi ona 0, konsola laboratoryjna informuje badacza o stanie czystym:
   ```text
   [STATUS: CZYSTO - Liczba kluczy użytkownika: 0]
   Informacja: Wszystkie dane użytkownika (login, token) zostały usunięte!
   Widoczne powyżej wpisy '__keyset__' to wyłącznie wewnętrzne metadane biblioteki Google Tink.
   ```

---

### 2.5. Aspekt badawczy do pracy magisterskiej: Status deprecacji `androidx.security.crypto`
W wersji `1.1.0` biblioteki Google oznaczyło klasy `EncryptedSharedPreferences`, `EncryptedFile` oraz `MasterKey` jako **przestarzałe (`@deprecated`)**. 
W pracy magisterskiej stanowi to doskonały punkt do analizy ewolucji bezpieczeństwa w systemie Android:
- **Przyczyna deprecacji:** `EncryptedSharedPreferences` opiera się pod maską na bibliotece Google Tink i zapisuje zestawy kluczy szyfrujących (*keysets*) w plikach XML. W przypadku nieprawidłowej obsługi procesu Android Auto Backup (przywrócenie bazy bez odpowiedniego klucza sprzętowego) lub nagłego braku zasilania, dochodziło do desynchronizacji klucza z Keystore i nieodwracalnych wyjątków `KeyStoreException`.
- **Wyciszenie ostrzeżeń (`@file:Suppress("DEPRECATION")`):** W projekcie laboratoryjnym świadomie zastosowano adnotację wyciszającą, ponieważ `EncryptedSharedPreferences` pozostaje de facto wzorcowym standardem branżowym w audytach bezpieczeństwa OWASP MASVS.
- **Nowoczesne alternatywy produkcyjne:** W docelowych systemach nowej generacji Google rekomenduje migrację w kierunku asynchronicznego **Jetpack DataStore** w połączeniu z biblioteką **Google Tink** lub bezpośrednie stosowanie systemowego API `javax.crypto.Cipher` (AES/GCM/NoPadding) wspieranego przez `AndroidKeyStore`.

---

## 3. Wykorzystane narzędzia badawcze i analityczne

| Narzędzie | Typ narzędzia | Zastosowanie w badaniu podatności M9 |
| :--- | :--- | :--- |
| **Android Debug Bridge (ADB)** | CLI / Diagnostyka platformy | Wykonywanie poleceń powłoki w kontekście uprawnień aplikacji (`run-as`) oraz ekstrakcja kopii zapasowej (`adb backup`). |
| **Android Studio Device File Explorer** | Graficzny eksplorator plików | Bezpośrednia nawigacja po strukturze katalogów pamięci wewnętrznej emulatora/urządzenia debugowalnego. |
| **Natywny moduł StorageDump** | Wbudowane narzędzie aplikacji | Zaimplementowana w laboratorium funkcja bezpośredniego zrzutu surowych bajtów (*Raw Disk Inspection*) prezentująca zawartość dysku w czasie rzeczywistym wewnątrz aplikacji. |
| **Android Backup Extractor (`abe.jar`)** | Narzędzie analizy śledczej | Specjalistyczny dekoder formatu `.ab` do archiwum `.tar` (niezależny od wersji nagłówka i platformy OS). |
| **Python (`zlib` + `tarfile`)** | Skrypt analityczny | Uniwersalna, międzyplatformowa metoda ekstrakcji danych z plików `.ab`. |

---

## 4. Procedura testowa i scenariusze laboratoryjne krok po kroku

### Krok 1: Instalacja i uruchomienie wariantu podatnego (`vulnerable`)
1. W terminalu przejdź do katalogu `client` i zainstaluj aplikację:
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\client
   .\gradlew.bat installVulnerableDebug
   ```
2. Otwórz aplikację na emulatorze i z menu wybierz kafelek **M9: Insecure Data Storage**.

### Krok 2: Wprowadzenie danych i badanie wariantu podatnego
1. W formularzu ekranu M9 wprowadź dane testowe (lub pozostaw domyślne):
   - **Użytkownik:** `admin`
   - **Token sesji:** `jwt_secret_token_session_998877`
   - **Tajna notatka w pliku:** `Karta: 4111-2222-3333-4444 (CVV: 999)`
2. Kliknij kolejno:
   - **1. Zapisz:** Dane zostają utrwalone w pamięci wewnętrznej.
   - **2. Odczytaj:** Weryfikuje, że aplikacja potrafi pobrać dane z powrotem.
   - **3. Zbadaj pliki:** Aplikacja wykonuje natychmiastowy odczyt surowych plików z dysku i wyświetla ich pełną zawartość w konsoli.
3. Zaobserwuj, że w konsoli wyświetliły się dokładne wartości w postaci jawnego tekstu.

### Krok 3: Niezależna weryfikacja zewnętrzna przez powłokę ADB
Wykorzystaj polecenie `adb shell run-as`, które pozwala audytorowi bezpieczeństwa na wcielenie się w tożsamość unikalnego UID aplikacji (dostępne dla każdej aplikacji zbudowanej z flagą `debuggable true`):

```powershell
# 1. Odczyt zawartości SharedPreferences:
adb shell "run-as pl.polsl.owasplab.vulnerable cat /data/user/0/pl.polsl.owasplab.vulnerable/shared_prefs/user_credentials.xml"

# 2. Odczyt pliku tekstowego z katalogu files:
adb shell "run-as pl.polsl.owasplab.vulnerable cat /data/user/0/pl.polsl.owasplab.vulnerable/files/secret_note.txt"
```

---

### Krok 4: Scenariusz ataku – Ekstrakcja danych przez kopię zapasową ADB (`adb backup`)

Jest to jeden z najbardziej krytycznych wektorów ataku w kategorii M9/M8, który pozwala wyciągnąć dane aplikacji z urządzenia podłączonego przez USB bez konieczności posiadania uprawnień roota.

Wszystkie artefakty badawcze, zrzuty pamięci oraz skrypty analityczne dla tego modułu gromadzone są w dedykowanym katalogu:
`artifacts/M09_backups/`

#### 4.1. Wykonanie kopii wariantu podatnego (`vulnerable`)
1. W terminalu przejdź do dedykowanego folderu artefaktów:
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\artifacts\M09_backups
   ```
2. Wykonaj zrzut kopii zapasowej pakietu podatnego:
   ```powershell
   adb backup -f backup_vulnerable.ab -noapk pl.polsl.owasplab.vulnerable
   ```
3. Na ekranie emulatora lub telefonu pojawi się systemowy monit o potwierdzenie:
   *„Pełna kopia zapasowa: Czy chcesz utworzyć kopię zapasową danych?”*
   Kliknij przycisk **Utwórz kopię zapasową moich danych** (pozostawiając pole hasła puste).
4. W katalogu `artifacts/M09_backups/` powstanie plik `backup_vulnerable.ab` o rozmiarze ok. 1.2–2.5 KB (zawierający pełne dane aplikacji).

---

#### 4.2. Dlaczego polecenie `dd` wymaga środowiska Linux/WSL i dlaczego często zawodzi?
W wielu poradnikach internetowych można spotkać uproszczone jednolinijkowe polecenie:
```bash
dd if=backup.ab bs=24 skip=1 | openssl zlib -d | tar -xvf -
```
W praktyce inżynierskiej i badawczej podejście to napotyka na poważne przeszkody techniczne:
1. **Brak polecenia `dd` w systemie Windows:** W natywnym terminalu PowerShell ani CMD polecenie `dd` nie istnieje. Wymaga ono zainstalowania i uruchomienia środowiska **WSL (Windows Subsystem for Linux)** lub Git Bash.
2. **Brak obsługi `zlib` w kompilacjach OpenSSL:** W większości nowoczesnych dystrybucji Linuksa (np. Ubuntu w WSL) narzędzie `openssl` jest kompilowane bez wbudowanego modułu `zlib`, co skutkuje natychmiastowym błędem: `Error: 'zlib' is not a recognized command` lub `zlib not supported`.
3. **Zmienna długość nagłówka pliku `.ab`:** Format Android Backup nie zawsze ma nagłówek o stałej długości 24 bajtów. Nagłówek jest tekstowy i ma strukturę:
   ```text
   ANDROID BACKUP
   <wersja_formatu: 1 do 5>
   <flaga_kompresji: 0 lub 1>
   <algorytm_szyfrowania: none / AES-256>
   ```
   W zależności od wersji systemu operacyjnego i znaków końca linii (`\n` vs `\r\n`), nagłówek może mieć 24, 31 lub więcej bajtów. Sztywne obcięcie `skip=1 bs=24` ucina strumień danych w złym miejscu, uszkadzając 2-bajtowy nagłówek strumienia zlib i powodując błąd dekompresji: `incorrect header check` lub `data error`.

---

#### 4.3. Analiza porównawcza narzędzi ekstrakcji: Skrypt Python (`extract_ab.py`) vs `abe.jar`

W analizie śledczej kopii zapasowych Androida stosuje się dwa główne narzędzia. Poniższa tabela przedstawia ich zestawienie porównawcze:

| Kryterium porównawcze | Skrypt Python (`extract_ab.py`) | Narzędzie Java (`abe.jar` - Android Backup Extractor) |
| :--- | :--- | :--- |
| **Rekomendacja w projekcie** | **Główna, rekomendowana metoda** | Metoda alternatywna / uzupełniająca |
| **Wsparcie wersji nagłówka** | **Pełne (v1 – v5):** Odczytuje linie nagłówka niezależnie od wersji formatu w Androidzie 11–17. | **Zmienne:** Starsze wersje z GitHuba wspierają tylko v1–v4 i zwracają błąd `Unsupported version: 5` na nowym Androidzie. |
| **Wymagane środowisko** | Standardowy Python 3 (brak zewnętrznych bibliotek – tylko wbudowane `zlib`, `tarfile`). | Wymaga zainstalowanego środowiska Java Runtime (JRE / JDK). |
| **Obsługa kopii z hasłem** | Tylko kopie nieszyfrowane (`encryption = none`). | Obsługuje deszyfrację AES-256 z hasłem użytkownika (PBKDF2). |
| **Szybkość i wygoda** | **1 krok:** Automatycznie dekompresuje i wypakowuje pliki do folderu `apps/`. | **2 kroki:** Najpierw konwersja `.ab` -> `.tar`, a następnie wywołanie `tar -xvf`. |
| **Transparentność akademicka** | **Bardzo wysoka:** 35 linii czytelnego kodu źródłowego do pracy magisterskiej. | Niska (zamknięta biblioteka binarna JAR). |

**Podsumowanie i wybór metody:**
- Do badań laboratoryjnych w niniejszym projekcie **zdecydowanie najlepiej używać skryptu Pythona (`extract_ab.py`)**. Jest natychmiastowy, bezbłędnie obsługuje wersję formatu 5 na emulatorze Android 17 i w jednym kroku rekonstruuje strukturę plików.
- `abe.jar` pozostaje przydatny wyłącznie w scenariuszach, w których użytkownik podczas monitu `adb backup` wprowadził własne hasło szyfrujące (wówczas nagłówek wskazuje `AES-256` zamiast `none`).

---

#### 4.4. Procedura ekstrakcji danych za pomocą skryptu Python (`extract_ab.py`)

Skrypt `artifacts/M09_backups/extract_ab.py` został zoptymalizowany pod kątem automatycznego wykrywania nagłówka oraz zgodności z Pythonem 3.12+ (parametr `filter='data'` chroniący przed podatnością *Tar-Slip*):

```python
# artifacts/M09_backups/extract_ab.py
import sys
import os
import zlib
import tarfile
import io

filename = sys.argv[1] if len(sys.argv) > 1 else "backup_vulnerable.ab"

if not os.path.exists(filename):
    print(f"[-] Błąd: Plik '{filename}' nie istnieje!")
    sys.exit(1)

with open(filename, "rb") as f:
    header_lines = 0
    while header_lines < 4:
        ch = f.read(1)
        if not ch:
            break
        if ch == b"\n":
            header_lines += 1
    
    compressed_data = f.read()

try:
    decompressed_data = zlib.decompress(compressed_data)
    output_dir = os.path.join(os.path.dirname(os.path.abspath(filename)), "extracted_backup")
    os.makedirs(output_dir, exist_ok=True)

    with tarfile.open(fileobj=io.BytesIO(decompressed_data)) as tar:
        members = tar.getmembers()
        if not members:
            print(f"[!] Uwaga: Archiwum jest puste (0 plików).")
            print(f"    Prawdopodobna przyczyna: aplikacja zabrania kopii (allowBackup=false) lub brak uprawnień device-transfer.")
        else:
            try:
                tar.extractall(path=output_dir, filter='data')
            except TypeError:
                tar.extractall(path=output_dir)
            
            abs_path = os.path.abspath(output_dir)
            print(f"[+] Sukces! Wyekstrahowano {len(members)} elementów do katalogu:")
            print(f"    --> {abs_path}")
            for m in members:
                print(f"        - {m.name} ({m.size} bajtów)")
except Exception as e:
    print(f"[-] Błąd dekompresji / rozpakowywania: {e}")
```

Uruchomienie ekstrakcji w folderze `artifacts/M09_backups/`:
```powershell
cd C:\Users\Michal\AndroidOwaspTop10Lab\artifacts\M09_backups
python extract_ab.py backup_vulnerable.ab
```

Struktura wyekstrahowanych danych w `artifacts/M09_backups/extracted_backup/`:
```text
extracted_backup/
└── apps/
    └── pl.polsl.owasplab.vulnerable/
        ├── _manifest
        ├── sp/
        │   └── user_credentials.xml      <--- [M9] Jawny login (admin) i token JWT!
        └── f/
            └── secret_note.txt           <--- [M9] Jawna notatka o karcie płatniczej!
```

---

#### 4.5. Alternatywna procedura ekstrakcji za pomocą `abe.jar` (gdy kopia ma hasło)
W przypadku korzystania z narzędzia Java:
```powershell
cd C:\Users\Michal\AndroidOwaspTop10Lab\artifacts\M09_backups
java -jar abe.jar unpack backup_vulnerable.ab backup_vulnerable.tar [opcjonalne_haslo]
tar -xvf backup_vulnerable.tar
```

---

#### 4.4. Analiza procesu tworzenia kopii w logcat oraz dlaczego powstaje plik `.ab` dla wariantu `secure`

Częstym zjawiskiem budzącym wątpliwości badaczy jest fakt, że po wykonaniu polecenia:
```powershell
adb backup -f backup_secure.ab -noapk pl.polsl.owasplab.secure
```
Na dysku komputera powstaje plik `backup_secure.ab`. Aby zrozumieć, czy i kiedy odmówiono wykonania kopii, należy przeanalizować logi systemowe usługi `BackupManagerService`.

##### A. Jak sprawdzić odmowę wykonania kopii w Logcat:
W terminalu PowerShell wykonaj polecenie filtrujące logi systemowe demona kopii zapasowej:
```powershell
adb logcat -d -s BackupManagerService
```

W zależności od konfiguracji manifestu i wariantu kompilacji, w Logcat zaobserwujesz następujące komunikaty:

1. **Gdy aplikacja zabrania tworzenia kopii (Kompilacja Release z `allowBackup="false"`):**
   ```text
   BackupManagerService: [UserID:0] Requesting backup: ... pkgs=[pl.polsl.owasplab.secure]
   BackupManagerService: Package pl.polsl.owasplab.secure does not allow backup, skipping.
   BackupManagerService: Adb backup processing complete.
   ```
   System operacyjny natychmiast odrzuca żądanie, a demon `adbd` zamyka połączenie. Do pliku na komputerze trafia wyłącznie pusty nagłówek tekstowy (tzw. pusty kontener o wielkości od kilkudziesięciu bajtów do ok. 1 KB, bez żadnych plików aplikacji wewnątrz).

2. **Gdy aplikacja nie kwalifikuje się do transferu D2D (np. brak sekcji `<device-transfer>` w `data_extraction_rules.xml` na Androidzie 12+):**
   ```text
   BackupManagerService: Package pl.polsl.owasplab.vulnerable is not eligible for backup, removing.
   ```
   Nowoczesny mechanizm Androida 12+ uznaje pakiet za niekwalifikujący się do eksportu przez kabel i usuwa go z kolejki przetwarzania.

3. **Różnica pomiędzy kompilacją `debug` a `release` (Kluczowy aspekt do pracy magisterskiej):**
   W trybie deweloperskim Android Studio automatycznie wstrzykuje flagę `android:debuggable="true"`. Na platformie Android narzędzie diagnostyczne `adb backup` traktuje pakiety debugowalne w sposób specjalny – pozwala deweloperowi na uruchomienie agenta kopii (`awaiting agent for pl.polsl.owasplab.secure... Calling doFullBackup()`). 
   Jednak w wariancie `secure`:
   - Do archiwum trafiają **wyłącznie pliki zaszyfrowane** (`secret_note_secure.bin` oraz `user_credentials_secure.xml`).
   - Sprzętowy klucz `MasterKey` z Android Keystore **nigdy nie wchodzi w skład kopii**!
   - W docelowej kompilacji produkcyjnej (`release` – `debuggable="false"`), system bezwzględnie blokuje nawet uruchomienie agenta kopii na podstawie `allowBackup="false"`.

---

#### 4.5. Jak odczytać i przeanalizować zawartość zaszyfrowanego pliku `.bin` (`secret_note_secure.bin`)?

W wariancie `secure` poufna notatka zapisywana jest do pliku binarnego `secret_note_secure.bin`. W badaniach laboratoryjnych należy rozpatrzyć dwa scenariusze odczytu:

##### 1. Uprawniony odczyt z poziomu aplikacji (Kod Kotlin):
Aplikacja, działając w tym samym procesie UID i posiadając dostęp do klucza `MasterKey` w Android Keystore, odczytuje i deszyfruje plik strumieniowo:
```kotlin
// Inicjalizacja instancji EncryptedFile powiązanej ze sprzętowym kluczem MasterKey:
val masterKey = MasterKey.Builder(context)
    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
    .build()

val encryptedFile = EncryptedFile.Builder(
    context,
    File(context.filesDir, "secret_note_secure.bin"),
    masterKey,
    EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
).build()

// Odszyfrowanie w locie i odczyt jawnego tekstu:
val plainTextNote = encryptedFile.openFileInput().use { inputStream ->
    inputStream.bufferedReader(Charsets.UTF_8).readText()
}
```
W interfejsie aplikacji naciśnięcie przycisku **„2. Odczytaj”** wywołuje powyższy mechanizm, prezentując w konsoli odszyfrowany ciąg znaków: `Karta: 4111-2222-3333-4444 (CVV: 999)`.

##### 2. Próba odczytu przez atakującego / audytora z zewnątrz (Spoza aplikacji):
Atakujący, który pobierze plik `secret_note_secure.bin` (przez wyciek z kopii zapasowej, przez `adb pull` lub za pomocą `adb shell run-as`), próbuje odczytać jego zawartość na komputerze:

- **Inspekcja heksadecymalna w PowerShell:**
  ```powershell
  # Wyświetlenie zrzutu bajtów w Windows PowerShell:
  Format-Hex .\extracted_backup\apps\pl.polsl.owasplab.secure\f\secret_note_secure.bin
  ```
  *(W systemach Linux / macOS odpowiednikiem jest polecenie `xxd secret_note_secure.bin` lub `hexdump -C`).*

- **Wynik analizy surowych bajtów:**
  ```text
             00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
  00000000   28 72 2E C5 8C 82 1F 6F 15 AF EF A9 A8 26 6F 85  (r.....o.....&o.
  00000010   3B 4C 1F D8 CD C2 53 08 4F 08 EC 66 62 08 81 A0  ;L....S.O..fb...
  00000020   CC 90 78 19 94 9D FB 78 69 02 0E A8 1A 13 CF 61  ..x....xi......a
  00000030   28 FC F5 FA 5A 0A 5B 7D CE 90 34 2D 0F 14 BB E4  (...Z.[}..4-....
  00000040   B4 C9 AE C3 37 0D 23 A1 AC E8 69 DA 8B 1F D1 F7  ....7.#...i.....
  00000050   14 59 1B BC C9 58 E1 EE 0C D1 A1 E7 9A           .Y...X.......
  ```

##### 3. Dlaczego pliku `.bin` NIE DA SIĘ odszyfrować na komputerze (np. w OpenSSL czy Pythonie)?
- **Format binarny:** Plik generowany przez `EncryptedFile` korzysta ze schematu `AES256_GCM_HKDF_4KB`. Zawiera 16-bajtowy losowy nagłówek (salt), po którym następują 4-kilobajtowe bloki szyfrogramu oraz 16-bajtowy tag uwierzytelniający MAC (GMAC).
- **Sprzętowa izolacja klucza (Hardware-backed Keystore):** Klucz symetryczny AES-256 został wygenerowany wewnątrz dedykowanego procesora bezpieczeństwa urządzenia (**TEE - Trusted Execution Environment** lub **StrongBox Keymaster**).
- **Brak możliwości eksportu:** Flagi systemowe klucza uniemożliwiają wyciągnięcie surowych bajtów klucza z telefonu (`KeyInfo.isInsideSecureHardware() == true`).
- Bez fizycznego dostępu do procesora kryptograficznego tego konkretnego urządzenia, złamanie takiego szyfrogramu wymagałoby wykonania ataku brute-force na przestrzeń klucza rzędu $2^{256}$ operacji, co jest współcześnie obliczeniowo niemożliwe.

---

### Krok 5: Instalacja i badanie wariantu bezpiecznego (`secure`)
1. Zainstaluj wariant bezpieczny:
   ```powershell
   .\gradlew.bat installSecureDebug
   ```
2. Uruchom aplikację `OWASP Lab (secure)`, wejdź w moduł M9 i wprowadź te same dane testowe.
3. Kliknij **1. Zapisz**, a następnie **3. Zbadaj pliki**.
4. W konsoli zaobserwuj strukturę pliku XML oraz zrzut heksadecymalny pliku binarnego.
5. Wykonaj weryfikację przez ADB:
   ```powershell
   adb shell "run-as pl.polsl.owasplab.secure cat /data/user/0/pl.polsl.owasplab.secure/shared_prefs/user_credentials_secure.xml"
   ```
6. Kliknij **4. Wyczyść**, a następnie **3. Zbadaj pliki** – zaobserwuj komunikat diagnostyczny wyjaśniający obecność metadanych keysetów Google Tink przy zerowej liczbie danych użytkownika.
7. Wykonaj próbę odczytu pliku binarnego:
   ```powershell
   adb shell "run-as pl.polsl.owasplab.secure xxd /data/user/0/pl.polsl.owasplab.secure/files/secret_note_secure.bin"
   ```

---

## 5. Wyniki eksperymentów i analiza porównawcza

### 5.1. Wyniki dla wariantu `vulnerable`

#### Zawartość pliku `shared_prefs/user_credentials.xml`:
```xml
<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <string name="token">jwt_secret_token_session_998877</string>
    <string name="username">admin</string>
</map>
```

#### Zawartość pliku `files/secret_note.txt`:
```text
Karta: 4111-2222-3333-4444 (CVV: 999)
```

**Ocena podatności:**
Brak jakiejkolwiek ochrony kryptograficznej. W przypadku przejęcia urządzenia (fizycznie, przez root exploit lub kopię zapasową ADB) atakujący uzyskuje natychmiastowy dostęp do poświadczeń i danych karty płatniczej.

---

### 5.2. Wyniki dla wariantu `secure`

#### Zawartość pliku `shared_prefs/user_credentials_secure.xml` (podczas zapisu):
```xml
<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <string name="__androidx_security_crypto_encrypted_prefs_key_keyset__">12a9017217246acd1e6817a3200d59e089f2716b379fa1abddbb11b168088faa452bc94b0a3088795fa4c8d31d5118a8700c8f00fbaea208ffc99c1c25dc3cbaa5ac26072874801d46ab019a9ff1ecf478c086c87dd5a0063c1ce6c23e30e6927310fefd9641ea8a80906e1c9a3e3161b73ebbce23ae8b3c0754578b9c86bc102727a80f4eeebba8a4f7d5f52ed4e3e87114f28b0080d859f5d910cb0306ba49e881ba283214301333f8d7f91a440897e4b8e401123c0a30747970652e676f6f676c65617069732e636f6d2f676f6f676c652e63727970746f2e74696e6b2e4165735369764b657910011897e4b8e4012001</string>
    <string name="ARyOMhcXrV0jpIXkgq5/PEHxngslcJSsvz9Vsho=">AQ5RS6kVEBvkWHPy33Tcmy//+o6olBr7DxWkWd1ieO7AwZkXE/Hwpa+ggkB1tA==</string>
    <string name="__androidx_security_crypto_encrypted_prefs_value_keyset__">1286013fcea7c7b3f8507c0e0399354c8c3e730bfc5d59407b1d8c7dc8e745707d3a45853ba63eab2f85464e6c9c2ded04d586781654f5e6e7a0844b8b0d0abbd13f47461bed607751ace47f1256718ee093b27d1142d4dc9c81899f809aa5524ccc0b1f4cf5224c5cf165823c81eceef839000eb4fe780bd4778f6cf37ce06b07b912971721e4cf821a4208a997c572123b0a30747970652e676f6f676c65617069732e636f6d2f676f6f676c652e63727970746f2e74696e6b2e41657347636d4b6579100118a997c5722001</string>
    <string name="ARyOMhcAOqbMTOORQVSixYTExZsaFQidiME=">AQ5RS6mSPkJ+xAlqfPAecW2HYTJYvWcGK6KeCPOXH22B1OnAoQfdZzN+VMRj5EYe0y4gHmzgXoivL4dSySAyrvf9IWIYy4Os</string>
</map>
```

#### Zawartość pliku `files/secret_note_secure.bin`:
```text
[Zaszyfrowany plik binarny AES-256-GCM, rozmiar: 93 bajtów]
Hex dump: 28722ec58c821f6f15afefa9a8266f853b4c1fd8cdc253084f08ec66620881a0cc907819949dfb7869020ea81a13cf6128fcf5fa5a0a5b7dce90342d0f14bbe4...
```

**Ocena wariantu bezpiecznego:**
- Ani nazwy kluczy (`username`, `token`), ani ich wartości nie są widoczne w postaci otwartej.
- Klucz kryptograficzny potrzebny do odszyfrowania danych jest zabezpieczony w Android Keystore i nie opuszcza sprzętowego modułu kryptograficznego.
- Nawet w przypadku zrzucenia zawartości całego systemu plików `/data`, napastnik dysponuje wyłącznie bezużytecznym szyfrogramem.

---

### 5.3. Zestawienie porównawcze wariantów

| Kryterium porównawcze | Wariant `vulnerable` | Wariant `secure` | Wymóg OWASP MASVS |
| :--- | :--- | :--- | :--- |
| **Mechanizm magazynu SharedPreferences** | Tradycyjne `SharedPreferences` | `EncryptedSharedPreferences` | MASVS-STORAGE-1 |
| **Format kluczy SharedPreferences** | Jawny tekst XML | Zaszyfrowane AES-256-SIV | MASVS-STORAGE-1 |
| **Format wartości SharedPreferences** | Jawny tekst XML | Szyfrogram AES-256-GCM | MASVS-STORAGE-1 |
| **Zapis plików (`filesDir`)** | Zwykły plik tekstowy UTF-8 | `EncryptedFile` (AES-GCM-HKDF) | MASVS-STORAGE-1 |
| **Magazyn kluczy kryptograficznych** | Brak kluczy | Sprzętowy Android Keystore | MASVS-STORAGE-1 |
| **Flaga `android:allowBackup` w manifeście** | `true` (podatność M9 / M8) | `false` (obrona obwodowa) | MASVS-STORAGE-2 |
| **Reguły ekstrakcji kopii zapasowej** | Zezwalające (domyślny brak wykluczeń) | Blokada całkowita (`allowBackup="false"`) | MASVS-STORAGE-2 |
| **Odporność na ekstrakcję przez `adb backup`** | **Brak** (pełny wyciek danych bez root) | **Pełna** (pusty kontener 1 KB, 0 danych) | MASVS-STORAGE-2 |
| **Odporność na inspekcję przez ADB / Root** | **Brak** (natychmiastowy odczyt) | **Pełna** (szyfrogram binarny) | MASVS-STORAGE-1 |

---

## 6. Środki zaradcze i dobre praktyki programistyczne (Remediation)

Aby skutecznie chronić dane lokalne w aplikacjach na system Android, programiści powinni stosować następujące wytyczne:

1. **Stosowanie sprzętowo wspieranego Android Keystore:**
   Klucze kryptograficzne nigdy nie mogą być wpisywane na stałe w kodzie aplikacji (*hardcoded keys*) ani przechowywane w zwykłych plikach. Zawsze należy generować je wewnątrz `AndroidKeyStore`.
2. **Wyłączenie automatycznych kopii zapasowych dla danych wrażliwych:**
   W pliku `AndroidManifest.xml` oraz w regułach `res/xml/data_extraction_rules.xml` i `backup_rules.xml` należy wyraźnie wykluczyć pliki zawierające tokeny i dane uwierzytelniające z procesu tworzenia kopii:
   ```xml
   <data-extraction-rules>
       <cloud-backup>
           <exclude domain="sharedpref" path="user_credentials_secure.xml"/>
           <exclude domain="file" path="secret_note_secure.bin"/>
       </cloud-backup>
   </data-extraction-rules>
   ```
3. **Szyfrowanie relacyjnych baz danych (SQLCipher / Room):**
   W przypadku korzystania z bazy SQLite (biblioteka Room), należy stosować rozszerzenie **SQLCipher**, w którym cała baza danych na dysku jest zaszyfrowana 256-bitowym kluczem AES.
4. **Czyszczenie pamięci operacyjnej (RAM):**
   Dane krytyczne (takie jak hasła czy numery PIN) powinny być przechowywane w tablicach znaków `CharArray` zamiast obiektów `String`. Obiekty `String` w środowisku Java/Android są niemutowalne i trafiają do puli *String Pool*, skąd mogą zostać wyciągnięte ze zrzutu sterty (*Heap Dump*) przed zadziałaniem Garbage Collectora. Po użyciu tablicy `CharArray` należy nadpisać ją zerami (`Arrays.fill(password, '0')`).

---

## 7. Wnioski do pracy magisterskiej

1. **Pozorna wystarczalność piaskownicy Androida:** Mechanizm izolacji procesów oparty na Linuksie chroni aplikację wyłącznie przed innymi standardowymi aplikacjami działającymi w tym samym systemie. Nie stanowi jednak żadnej bariery w przypadku kradzieży fizycznej, ataków klasy root, nieautoryzowanych kopii ADB ani luk w oprogramowaniu układowym.
2. **Zasada minimalizmu danych (Data Minimization):** Najlepszym zabezpieczeniem danych jest ich nieprzechowywanie. Aplikacje mobilne powinny utrwalać lokalnie wyłącznie te dane, które są bezwzględnie niezbędne do działania w trybie offline. Wrażliwe poświadczenia powinny być natychmiast wymieniane na krótkoterminowe tokeny sesyjne.
3. **Sprzętowa ochrona klucza jako fundament:** Bezpieczeństwo dowolnego algorytmu kryptograficznego opiera się na bezpieczeństwie jego klucza. Zastosowanie Android Keystore zapewnia, że nawet w przypadku całkowitej kompromitacji jądra systemu operacyjnego, materiał klucza chroniony w odizolowanym procesorze bezpieczeństwa (StrongBox / TEE) nie może zostać wyeksportowany w postaci jawnej.
4. **Kluczowa rola konfiguracji kopii zapasowych:** Powszechny błąd polegający na pozostawieniu nieskonfigurowanych plików reguł przy jednoczesnym włączeniu `allowBackup="true"` całkowicie niweczy lokalne mechanizmy ochrony danych. Odpowiednie zarządzanie atrybutami kopii w manifeście jest równie istotne jak samo szyfrowanie plików.
