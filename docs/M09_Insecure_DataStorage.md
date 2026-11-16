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
                  |  [Akcje: Zapisz / Odczytaj / Zbadaj / Wyczyść|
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
|    (wyciek przez adb backup) |           |                                              |
|                              |           | 4. AndroidManifest.xml                       |
|                              |           |    android:allowBackup="false"               |
|                              |           |    tools:replace="android:allowBackup"       |
+──────────────────────────────+           +──────────────────────────────────────────────+
```

### 2.1. Wariant podatny (`vulnerable`)
Zaimplementowany w klasie `VulnerableDataStorageClient` w pliku `app/src/vulnerable/java/pl/polsl/owasplab/m9_datastorage/DataStorageClientFactory.kt` oraz w manifeście `app/src/vulnerable/AndroidManifest.xml`:
1. **Konfiguracja manifestu (`android:allowBackup="true"`):**
   ```xml
   <!-- M9 allowBackup -->
   <application
       android:allowBackup="true"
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
   <!-- M9 allowBackup -->
   <application
       android:allowBackup="false"
       android:usesCleartextTraffic="false"
       tools:replace="android:allowBackup" />
   ```
   Atrybut `tools:replace="android:allowBackup"` nadpisuje wartość bazową z manifestu głównego, bezwzględnie blokując ekstrakcję danych za pomocą polecenia `adb backup` oraz wykluczając aplikację z automatycznego backupu do chmury Google.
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

### 2.3. Aspekt badawczy do pracy magisterskiej: Status deprecacji `androidx.security.crypto`
W wersji `1.1.0` biblioteki Google oznaczyło klasy `EncryptedSharedPreferences`, `EncryptedFile` oraz `MasterKey` jako **przestarzałe (`@deprecated`)**. 
W pracy magisterskiej stanowi to doskonały punkt do analizy ewolucji bezpieczeństwa w systemie Android:
- **Przyczyna deprecacji:** `EncryptedSharedPreferences` opiera się pod maską na bibliotece Google Tink i zapisuje zestawy kluczy szyfrujących (*keysets*) w plikach XML. W przypadku nieprawidłowej obsługi procesu Android Auto Backup (przywrócenie bazy bez odpowiedniego klucza sprzętowego) lub nagłego braku zasilania, dochodziło do desynchronizacji klucza z Keystore i nieodwracalnych wyjątków `KeyStoreException`.
- **Wyciszenie ostrzeżeń (`@file:Suppress("DEPRECATION")`):** W projekcie laboratoryjnym świadomie zastosowano adnotację wyciszającą, ponieważ `EncryptedSharedPreferences` pozostaje de facto wzorcowym standardem branżowym w audytach bezpieczeństwa OWASP MASVS.
- **Nowoczesne alternatywy produkcyjne:** W docelowych systemach nowej generacji Google rekomenduje migrację w kierunku asynchronicznego **Jetpack DataStore** w połączeniu z biblioteką **Google Tink** lub bezpośrednie stosowanie systemowego API `javax.crypto.Cipher` (AES/GCM/NoPadding) wspieranego przez `AndroidKeyStore`.

---

## 3. Wykorzystane narzędzia badawcze i analityczne

| Narzędzie | Typ narzędzia | Zastosowanie w badaniu podatności M9 |
| :--- | :--- | :--- |
| **Android Debug Bridge (ADB)** | CLI / Diagnostyka platformy | Wykonywanie poleceń powłoki w kontekście uprawnień aplikacji (`run-as`) oraz weryfikacja zawartości systemu plików `/data/data/`. |
| **Android Studio Device File Explorer** | Graficzny eksplorator plików | Bezpośrednia nawigacja po strukturze katalogów pamięci wewnętrznej emulatora/urządzenia debugowalnego. |
| **Natywny moduł StorageDump** | Wbudowane narzędzie aplikacji | Zaimplementowana w laboratorium funkcja bezpośredniego zrzutu surowych bajtów (*Raw Disk Inspection*) prezentująca zawartość dysku w czasie rzeczywistym wewnątrz aplikacji. |
| **Kompilator R8 / ProGuard** | Optymalizator i obfuscator kodu | Weryfikacja reguł ochrony metadanych i klas modelu danych. |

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

### Krok 4: Scenariusz ataku – Ekstrakcja danych przez kopię zapasową ADB (`adb backup`) bez uprawnień root
Jest to jeden z najbardziej krytycznych wektorów ataku w kategorii M9/M8, który nie wymaga żadnych exploitów ani praw roota na urządzeniu:

1. **Atak na wariant podatny (`vulnerable`):**
   W terminalu na komputerze wykonaj zrzut kopii zapasowej aplikacji:
   ```powershell
   adb backup -f backup_vulnerable.ab -noapk pl.polsl.owasplab.vulnerable
   ```
   Na ekranie emulatora/telefonu pojawi się monit o potwierdzenie kopii (*Utwórz kopię zapasową moich danych*) – kliknij przycisk bez podawania hasła.
2. **Struktura i rozpakowanie pliku `.ab`:**
   Plik kopii Androida składa się z 24-bajtowego nagłówka tekstowego (`ANDROID BACKUP\n1\n...`) oraz strumienia spakowanego algorytmem DEFLATE (format TAR).
   W systemie Linux/macOS lub PowerShell (z narzędziem openssl / tar) można rozpakować archiwum:
   ```bash
   dd if=backup_vulnerable.ab bs=24 skip=1 | openssl zlib -d | tar -xvf -
   ```
   (Alternatywnie można użyć popularnego narzędzia open-source **Android Backup Extractor** - `abe.jar`).
3. **Wynik ekstrakcji:**
   W wyodrębnionym katalogu `apps/pl.polsl.owasplab.vulnerable/sp/user_credentials.xml` znajduje się jawny plik XML z loginem i tokenem sesji.
4. **Weryfikacja ochrony wariantu `secure`:**
   Spróbuj wykonać to samo polecenie dla wariantu zabezpieczonego:
   ```powershell
   adb backup -f backup_secure.ab -noapk pl.polsl.owasplab.secure
   ```
   Ponieważ wariant `secure` ma ustawione `android:allowBackup="false"`, system Android odmawia eksportu danych aplikacji. Wygenerowany plik `.ab` ma rozmiar 0 bajtów lub zawiera wyłącznie pusty nagłówek, a dane użytkownika pozostają całkowicie bezpieczne.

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

#### Zawartość pliku `shared_prefs/user_credentials_secure.xml`:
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
| **Odporność na ekstrakcję przez `adb backup`** | **Brak** (pełny wyciek danych bez root) | **Pełna** (kopia zablokowana) | MASVS-STORAGE-2 |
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
