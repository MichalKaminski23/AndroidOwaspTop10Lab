# M04: Insufficient Input/Output Validation (Niedostateczna Walidacja Danych Wejściowych i Wyjściowych)

Dokumentacja laboratoryjna i opracowanie badawcze na potrzeby pracy magisterskiej.

---

## 1. Wprowadzenie teoretyczne i klasyfikacja OWASP

### 1.1. Definicja i ramy OWASP Mobile Top 10
Kategoria **M4: Insufficient Input/Output Validation** (według klasyfikacji **OWASP Mobile Top 10 2024**) obejmuje błędy wynikające z braku weryfikacji, filtrowania lub kanonizacji danych pochodzących ze źródeł zewnętrznych (pola formularzy, parametry URL, zagnieżdżone obiekty `Intent`, odpowiedzi sieciowe) oraz braku odpowiedniego kodowania wyjścia (*Output Encoding*) podczas renderowania treści lub budowania zapytań.

W standardzie **OWASP MASVS** wymagania powiązane z tą kategorią rozkładają się na kilka domen:
- **MASVS-CODE / Walidacja IPC:** Komponenty odbierające dane z zewnątrz (`Intent`, głębokie linki) muszą weryfikować cel, akcję, pakiet oraz flagi uprawnień URI przed dalszym przekazaniem.
- **MASVS-PLATFORM-2 (`WebView`):** Komponenty `WebView` ładujące lub wyświetlające dane użytkownika nie mogą domyślnie udostępniać JavaScriptu, lokalnego systemu plików ani natywnych obiektów `@JavascriptInterface`.
- **MASVS-STORAGE / Bazy danych:** Zapytania do lokalnych baz **SQLite** muszą korzystać z bindowanych parametrów (`?`) zamiast sklejania ciągów tekstowych.

### 1.2. Model zagrożeń i wektory ataku
1. **SQL Injection w lokalnej bazie SQLite:** Przekazanie surowego ciągu użytkownika bezpośrednio do `rawQuery("... WHERE owner = '$input'")` pozwala zmodyfikować logikę klauzuli `WHERE` (np. `' OR '1'='1`) i zrzucić prywatne rekordy innych użytkowników lub zaszyte sekrety.
2. **Cross-Site Scripting (XSS) i nadużycie `@JavascriptInterface` w `WebView`:** Wyświetlenie niezakodowanego wejścia HTML w komponencie `WebView` z włączonym `javaScriptEnabled = true` i wyeksponowanym mostkiem `@JavascriptInterface` pozwala wstrzykniętemu kodowi JavaScript odczytać sekrety warstwy natywnej Kotlin/Java.
3. **Intent Redirection (przekierowanie Intentów):** Wyeksportowana aktywność pełniąca rolę routera/trampoliny (`android:exported="true"`), która wywołuje `startActivity()` na zagnieżdżonym obiekcie `Intent` (lub URI z parametru zewnętrznego) bez walidacji, umożliwia zewnętrznym aplikacjom albo wywołaniom ADB uruchomienie prywatnych aktywności (`android:exported="false"`) lub nadużycie flag `FLAG_GRANT_READ_URI_PERMISSION`.
4. **Brak walidacji wejścia/wyjścia i Path Traversal w API:** Backend bez walidacji formatu/długości danych wejściowych, bez encjowania HTML (`html.escape`) oraz bez kanonizacji nazw plików odbija surowe payloady XSS i dopuszcza ucieczkę poza katalog docelowy (`../`).

---

## 2. Architektura laboratorium i implementacja

Moduł M4 obejmuje aktywność główną [`M4ValidationActivity`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m4_validation/M4ValidationActivity.kt), wyspecjalizowane ekrany [`M4WebViewActivity`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m4_validation/M4WebViewActivity.kt), [`M4RedirectTrampolineActivity`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m4_validation/M4RedirectTrampolineActivity.kt) oraz prywatny komponent [`M4InternalSecretActivity`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m4_validation/M4InternalSecretActivity.kt), a także dedykowany router FastAPI [`server/routers/m4_validation.py`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/server/routers/m4_validation.py).

```
                  +------------------------------------------------------+
                  |              M4ValidationActivity (UI)               |
                  |                                                      |
                  |  [Pola] Właściciel/SQL (' OR '1'='1),                |
                  |         Komentarz HTML (<img onerror=AndroidBridge>) |
                  |                                                      |
                  |  [Akcje: 1. SQLite (SQLi) / 2. WebView (XSS) /       |
                  |   3. Intent Redirection / 4. Walidacja API /         |
                  |   5. Audyt M4]                                       |
                  +------------------------------------------------------+
                                             │
                               Interfejs: ValidationClient
                                             │
              ┌──────────────────────────────┴──────────────────────────────┐
              ▼                                                             ▼
+───────────────────────────────────────+       +───────────────────────────────────────────────+
|    Wariant VULNERABLE (HTTP)          |       |    Wariant SECURE (HTTPS + Pinning)           |
|                                       |       |                                               |
| 1. SQLite (SQLi):                     |       | 1. SQLite (SQLi):                             |
|    queryNotesUnsafe() -> rawQuery()   |       |    Regex ^[a-zA-Z0-9_.-]{1,32}$ +             |
|    z konkatenacją '$rawOwnerInput'    |       |    SQLiteQueryBuilder(strict=true) + '?'      |
|    -> zrzut rekordów admina (is_priv) |       |    -> payload SQLi odrzucony!                 |
|                                       |       |                                               |
| 2. WebView (XSS + JS Bridge):         |       | 2. WebView (XSS):                             |
|    javaScriptEnabled = true           |       |    javaScriptEnabled = false                  |
|    allowFileAccess = true             |       |    allowFileAccess = false, brak JS Bridge    |
|    @JavascriptInterface AndroidBridge |       |    TextUtils.htmlEncode(rawInput)             |
|    -> XSS kradnie sekret aplikacji!   |       |    + whitelist hostów HTTPS w WebViewClient   |
|                                       |       |                                               |
| 3. Intent Redirection:                |       | 3. Intent Redirection:                        |
|    M4RedirectTrampolineActivity       |       |    IntentSanitizer.Builder()                  |
|    wywołuje startActivity() w ciemno  |       |      .allowComponent(M4ValidationActivity)    |
|    -> otwiera prywatne                |       |      .build().sanitizeByThrowing()            |
|    M4InternalSecretActivity (exp=false)|      |    -> SecurityException (blokada!)            |
|                                       |       |                                               |
| 4. Backend API:                       |       | 4. Backend API:                               |
|    POST /api/m4/unsecure/comment-     |       |    POST /api/m4/secure/comment-preview        |
|    preview -> odbija surowy HTML      |       |    -> Pydantic pattern (HTTP 422) +           |
|    + Path Traversal w file-preview    |       |       html.escape() + whitelist plików        |
+───────────────────────────────────────+       +───────────────────────────────────────────────+
```

### 2.1. Endpointy backendu M4 (`server/routers/m4_validation.py`)
Router `APIRouter(prefix="/api/m4", tags=["M4 - Walidacja wejścia i wyjścia"])` udostępnia dwie pary endpointów oraz podgląd HTML:
1. `POST /api/m4/unsecure/comment-preview` vs `POST /api/m4/secure/comment-preview` — model `M4SecureCommentRequest` wymusza białą listę `pattern=r"^[a-zA-Z0-9_.-]+$"` (`min_length=2`, `max_length=32`) na polu `author`, usuwa znaki sterujące i koduje wyjście przez `html.escape(..., quote=True)` z nagłówkiem `X-Content-Type-Options: nosniff`.
2. `GET /api/m4/unsecure/comment-html` — zwraca `HTMLResponse` bez escapowania (test Reflected XSS).
3. `GET /api/m4/unsecure/file-preview?filename=...` vs `GET /api/m4/secure/file-preview?filename=...` — symuluje atak **Path Traversal** (`../../core/config.py`) w wersji podatnej oraz blokuje go wyrażeniem `M4_SAFE_FILENAME_RE` i białą listą zasobów (`HTTP 400`) w wersji bezpiecznej.

### 2.2. Wariant podatny (`vulnerable`)
Zaimplementowany w `VulnerableValidationClient` (`app/src/vulnerable/java/pl/polsl/owasplab/m4_validation/ValidationClientFactory.kt`), klasach wspólnych oraz manifeście `app/src/vulnerable/AndroidManifest.xml`:
- **SQLite `rawQuery` (`M4NotesDbHelper.queryNotesUnsafe`, linie 113–125):**
  ```kotlin
  val sql = "SELECT ... FROM notes WHERE is_private = 0 AND owner = '$rawOwnerInput'"
  readableDatabase.rawQuery(sql, null)
  ```
- **Niebezpieczny `WebView` (`buildWebViewConfig`, linie 66–84 oraz `M4WebViewActivity.kt`, linie 46–79):** Włączone `javaScriptEnabled = true`, `allowFileAccess = true`, brak kodowania HTML oraz podpięty `@JavascriptInterface` `AndroidBridge` z metodami `getAppSecret()` i `reportLeak()`.
- **Intent Redirection (`evaluateIntentRedirect`, linie 101–152):** Wyeksportowana aktywność `M4RedirectTrampolineActivity` przyjmuje zagnieżdżony `Intent` (`extra_next_intent`) lub nazwę klasy/URI (`extra_target_class`, `extra_redirect_uri`) i przekazuje go bezpośrednio do `startActivity()` bez sprawdzania docelowego komponentu ani flag `FLAG_GRANT_READ_URI_PERMISSION`.

### 2.3. Wariant bezpieczny (`secure`)
Zaimplementowany w `SecureValidationClient` (`app/src/secure/java/pl/polsl/owasplab/m4_validation/ValidationClientFactory.kt`) z użyciem `SecureOkHttpProvider`:
- **Walidacja + parametryzacja SQL (`searchNotes`, linie 39–62 oraz `M4NotesDbHelper.queryNotesSafe`, linie 128–153):** Biała lista `Regex("^[a-zA-Z0-9_.-]{1,32}$")` odrzuca znaki specjalne przed dotarciem do bazy, a warstwa SQLite używa trybu ścisłego `SQLiteQueryBuilder().apply { setStrict(true) }` z bindowanym argumentem `?`.
- **Utwardzony `WebView` (`buildWebViewConfig` / `isUrlAllowedInWebView`, linie 64–89):** Wyłączone `javaScriptEnabled = false`, `allowFileAccess = false`, brak `@JavascriptInterface`, wejście kodowane przez `TextUtils.htmlEncode(rawInput)`, a nawigacja ograniczona do `https` i dozwolonych hostów (`localhost`, `127.0.0.1`, `polsl.pl`).
- **Ochrona przed Intent Redirection (`evaluateIntentRedirect`, linie 147–180):** Wykorzystuje **`androidx.core.content.IntentSanitizer`** z jawną białą listą komponentów i akcji (bez wywołania `allowFlags()`, dzięki czemu odrzuca również `FLAG_GRANT_READ_URI_PERMISSION`):
  ```kotlin
  val sanitized = IntentSanitizer.Builder()
      .allowComponent(ComponentName(context, M4ValidationActivity::class.java))
      .allowPackage(context.packageName)
      .allowAction(Intent.ACTION_VIEW)
      .build()
      .sanitizeByThrowing(candidateIntent)
  ```

### 2.4. Zestawienie miejsc w kodzie (porównanie `vulnerable` vs `secure`)

| Aspekt / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Warstwa wspólna / Backend |
| :--- | :--- | :--- | :--- |
| **Zapytania SQLite (SQL Injection)** | `ValidationClientFactory.kt` (`vulnerable`, linie 37–64) -> `M4NotesDbHelper.queryNotesUnsafe()` (linie 113–125): konkatenacja `'$rawOwnerInput'` | `ValidationClientFactory.kt` (`secure`, linie 31, 39–62) -> regex `OWNER_ALLOWLIST_REGEX` + `queryNotesSafe()` (`SQLiteQueryBuilder.setStrict(true)` + `?`, linie 128–153) | [`M4NotesDbHelper.kt`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m4_validation/M4NotesDbHelper.kt) |
| **Konfiguracja `WebView` i XSS** | `ValidationClientFactory.kt` (`vulnerable`, linie 66–86): `javaScriptEnabled=true`, `allowFileAccess=true`, `exposeJsBridge=true`, brak `htmlEncode` | `ValidationClientFactory.kt` (`secure`, linie 32, 64–89): `javaScriptEnabled=false`, `TextUtils.htmlEncode()`, `ALLOWED_WEBVIEW_HOSTS` | [`M4WebViewActivity.kt`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m4_validation/M4WebViewActivity.kt) (linie 46–80, 139–155) |
| **Obsługa przekierowań (`Intent Redirection`)** | `ValidationClientFactory.kt` (`vulnerable`, linie 101–152): zwraca niezweryfikowany `launchIntent` wprost do `startActivity()` | `ValidationClientFactory.kt` (`secure`, linie 105–180): `IntentSanitizer.Builder().allowComponent(...).build().sanitizeByThrowing(...)` | [`M4RedirectTrampolineActivity.kt`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m4_validation/M4RedirectTrampolineActivity.kt) (linie 35–49) oraz prywatny [`M4InternalSecretActivity.kt`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m4_validation/M4InternalSecretActivity.kt) |
| **Manifest komponentów M4** | `app/src/vulnerable/AndroidManifest.xml` (linie 18–22): `M4RedirectTrampolineActivity` z `exported="true"` | `app/src/secure/AndroidManifest.xml` (linie 17–20): `M4RedirectTrampolineActivity` z `exported="true"` zmienionym na `exported="false"` + `IntentSanitizer` | `app/src/main/AndroidManifest.xml` (linie 35–46): `M4InternalSecretActivity` ma `android:exported="false"` |
| **Walidacja wejścia/wyjścia w API** | `ValidationClientFactory.kt` (`vulnerable`, linie 154–180) -> `POST /api/m4/unsecure/comment-preview` | `ValidationClientFactory.kt` (`secure`, linie 182–213) -> `POST /api/m4/secure/comment-preview` (HTTPS + SSL Pinning) | `server/routers/m4_validation.py`: `comment-preview` (linie 41–85) oraz `file-preview` (linie 102–153) |

---

## 3. Wykorzystane narzędzia badawcze i ich rola

| Narzędzie | Typ / Rola | Zastosowanie w module M4 |
| :--- | :--- | :--- |
| **ADB (`am start` / `logcat`)** | Narzędzie diagnostyczne | Zewnętrzne wywołanie podatnej trampoliny `M4RedirectTrampolineActivity` (bypass `exported="false"`) oraz podgląd logów `OWASP_M4`. |
| **Burp Suite / PowerShell** | Proxy / Klient HTTP | Testowanie odbicia surowego HTML (XSS), walidacji Pydantic (`HTTP 422`) oraz ataku Path Traversal (`../`) w API. |
| **JADX-GUI** | Dekompilator DEX | Identyfikacja konkatenacji SQL w `queryNotesUnsafe()`, metod `@JavascriptInterface` (`AndroidBridge`) oraz braku walidacji w trampolinie. |
| **Docker Engine** | Wirtualizacja backendu | Uruchomienie endpointów `/api/m4/*` porównujących brak filtracji ze ścisłą walidacją Pydantic i `html.escape()`. |

---

## 4. Procedura testowa i scenariusze laboratoryjne krok po kroku

### Krok 1: Uruchomienie backendu i instalacja wariantów
```powershell
cd C:\Users\Michal\AndroidOwaspTop10Lab\server
docker compose up -d --build

cd C:\Users\Michal\AndroidOwaspTop10Lab\client
.\gradlew.bat installVulnerableDebug installSecureDebug
```

---

### Krok 2: Scenariusz A – SQL Injection, WebView XSS i Intent Redirection (`vulnerable`)
1. Uruchom aplikację **OWASP Vuln** i otwórz kafelek **M4: Insufficient Input/Output Validation**.
2. **Test 1 — SQL Injection w lokalnej bazie SQLite:**
   - Pozostaw domyślny payload `' OR '1'='1` w pierwszym polu i kliknij **1. SQLite (SQLi)**.
   - **Obserwacja:** Zamiast zwrócenia samych publicznych notatek wskazanego właściciela, zapytanie `WHERE is_private = 0 AND owner = '' OR '1'='1'` zwraca **wszystkie 4 wiersze**, w tym tajne rekordy administratora (`#3`, `#4`) z flagą `FLAG{M4_SQLI_PRIVATE_ROW_DUMPED}`.
3. **Test 2 — XSS oraz wyciek przez `@JavascriptInterface` w `WebView`:**
   - Pozostaw domyślny payload `<img src=x onerror="AndroidBridge.reportLeak('XSS: '+AndroidBridge.getAppSecret())">` i kliknij **2. WebView (XSS)**.
   - **Obserwacja:** Otwiera się [`M4WebViewActivity`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m4_validation/M4WebViewActivity.kt), kod JavaScript z atrybutu `onerror` wykonuje się automatycznie, odczytuje sekret z natywnego obiektu `AndroidBridge` i raportuje w konsoli **`XSS + JS BRIDGE!`**: `M4_WEBVIEW_INTERNAL_SECRET_2026`.
4. **Test 3 — Intent Redirection (z UI oraz przez ADB):**
   - Wróć do ekranu M4 i kliknij **3. Intent Redirection** — trampolina przekierowuje wprost do prywatnej aktywności [`M4InternalSecretActivity`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m4_validation/M4InternalSecretActivity.kt) mimo `android:exported="false"`, z zachowaną flagą `FLAG_GRANT_READ_URI_PERMISSION=true`.
   - Odtwórz ten sam atak z zewnątrz przez ADB (najpierw sprawdź, że bezpośrednie uruchomienie kończy się błędem `SecurityException`, a przez trampolinę — sukcesem):
     ```powershell
     adb shell am start -n pl.polsl.owasplab.vulnerable/pl.polsl.owasplab.m4_validation.M4RedirectTrampolineActivity --es extra_target_class pl.polsl.owasplab.m4_validation.M4InternalSecretActivity --es extra_attacker_note ADB_POC
     ```
5. **Test 4 — Brak walidacji w API (`4. Walidacja API`):**
   - Kliknij **4. Walidacja API** — endpoint `POST /api/m4/unsecure/comment-preview` zwraca **`HTTP 200`** i niezakodowany ciąg HTML (`rendered_html`).

---

### Krok 3: Scenariusz B – Walidacja wejścia, `IntentSanitizer` i neutralizacja XSS w wariancie `secure`
1. Uruchom aplikację **OWASP Sec** i otwórz moduł **M4: Insufficient Input/Output Validation**.
   *(Jeśli na emulatorze jest ustawione proxy Burp Suite, wyłącz je w ustawieniach Wi-Fi na czas testu połączeń HTTPS z Certificate Pinningiem).*
2. **Test 1 — Ochrona SQLite (`1. SQLite (SQLi)`):**
   - Dla `' OR '1'='1` aplikacja natychmiast blokuje wejście na poziomie białej listy (`ODRZUCONO`), a zapytanie do bazy używa wyłącznie `SQLiteQueryBuilder(strict=true)` i parametrów `?`.
   - Zmień pierwsze pole na `janek` i kliknij **1. SQLite (SQLi)** -> zwraca wyłącznie 2 publiczne notatki użytkownika `janek`.
3. **Test 2 — Bezpieczny `WebView` (`2. WebView (XSS)`):**
   - Kliknij **2. WebView (XSS)** — JavaScript i `allowFileAccess` są wyłączone, brak `AndroidBridge`, a payload `<img ...>` został zakodowany funkcją `TextUtils.htmlEncode()` i wyświetla się w podglądzie wyłącznie jako bezpieczny tekst (`XSS ZABLOKOWANY`).
4. **Test 3 — Blokada Intent Redirection przez `IntentSanitizer` i `exported="false"` (`3. Intent Redirection` i ADB):**
   - Kliknij **3. Intent Redirection** w aplikacji **OWASP Sec** — aplikacja **nie przechodzi na żaden inny ekran**, lecz na bieżącym ekranie `M4ValidationActivity` wywołuje `IntentSanitizer.sanitizeByThrowing()`, który rzuca `SecurityException: Component is not allowed` i raportuje w konsoli **`INTENT SANITIZER OK`**.
   - Uruchom ten sam atak zewnętrzny z PowerShell przez ADB:
     ```powershell
     adb shell am start -n pl.polsl.owasplab.secure/pl.polsl.owasplab.m4_validation.M4RedirectTrampolineActivity --es extra_target_class pl.polsl.owasplab.m4_validation.M4InternalSecretActivity --es extra_attacker_note ADB_POC
     ```
   - **Obserwacja:** Ponieważ `M4RedirectTrampolineActivity` w [manifeście secure](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/secure/AndroidManifest.xml) ma ustawione `android:exported="false"`, system Android natychmiast blokuje wywołanie z zewnątrz błędem **`java.lang.SecurityException: Permission Denial`** (żaden widok nie zostaje uruchomiony).
5. **Test 4 — Walidacja Pydantic i kodowanie HTML po stronie API (`4. Walidacja API`):**
   - Przy autorze `' OR '1'='1` serwer zwraca **`HTTP 422 Unprocessable Entity`** (odrzucenie przez wyrażenie regularne).
   - Po zmianie autora na `janek` serwer zwraca **`HTTP 200 OK`**, ale treść `comment` w `rendered_html` jest zakodowana encjami (`&lt;img ...&gt;`).

---

## 5. Wyniki eksperymentów i analiza porównawcza

| Cecha / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Wymóg OWASP MASVS |
| :--- | :--- | :--- | :--- |
| **Zapytania SQLite** | Konkatenacja w `rawQuery()` (`' OR '1'='1` zwraca tajne wiersze) | Regex whitelist + `SQLiteQueryBuilder(strict=true)` + `?` | MASVS-STORAGE / CODE |
| **Konfiguracja `WebView`** | `javaScriptEnabled=true`, `allowFileAccess=true`, brak escapowania | `javaScriptEnabled=false`, `allowFileAccess=false`, `TextUtils.htmlEncode()` | MASVS-PLATFORM-2 |
| **Dostęp natywny z JS** | Wyeksponowany `@JavascriptInterface AndroidBridge` (wyciek sekretu) | Brak mostka JS + biała lista hostów `https://` w `WebViewClient` | MASVS-PLATFORM-2 |
| **Przekierowanie Intentów** | Brak kontroli celu i flag (`startActivity` uruchamia `exported="false"`) | `IntentSanitizer.Builder().allowComponent(...).sanitizeByThrowing()` | MASVS-PLATFORM-1 |
| **Walidacja wejścia/wyjścia API** | Brak walidacji (`HTTP 200`, surowy HTML i Path Traversal `../`) | Pydantic `pattern` (`HTTP 422`), `html.escape()` oraz whitelist nazw plików | MASVS-CODE / API |

---

## 6. Środki zaradcze (Remediation & Defense in Depth)

1. **Parametryzacja zapytań SQL i walidacja białą listą:**
   Każde zapytanie SQLite musi wiązać dane użytkownika poprzez `?` (`selectionArgs` lub `SQLiteQueryBuilder` w trybie ścisłym), a identyfikatory/parametry warto dodatkowo sprawdzać białą listą znaków jeszcze przed warstwą bazodanową.
2. **Minimalne uprawnienia `WebView` i kodowanie wyjścia:**
   Nie należy włączać `javaScriptEnabled` ani `allowFileAccess`, jeśli `WebView` służy wyłącznie do prezentacji statycznej treści. Każdą wartość pochodzącą od użytkownika trzeba zakodować (`TextUtils.htmlEncode`), a nawigację w `shouldOverrideUrlLoading()` ograniczyć do zaufanych domen `https://`.
3. **Ochrona przed Intent Redirection za pomocą `IntentSanitizer`:**
   Jeśli eksportowany komponent musi przekazywać dalej `Intent`, należy użyć `androidx.core.content.IntentSanitizer`, jawnie wskazując dozwolone komponenty (`allowComponent`), pakiety (`allowPackage`) i akcje (`allowAction`), a także nie zezwalać na flagi `FLAG_GRANT_READ_URI_PERMISSION` / `FLAG_GRANT_WRITE_URI_PERMISSION`.

---

## 7. Wnioski do pracy magisterskiej

1. **Jedno brakujące ogniwo walidacji otwiera wiele warstw systemu:** Brak walidacji danych wejściowych w aplikacji mobilnej nie ogranicza się do klasycznego API — w środowisku Androida skutkuje lokalnym **SQL Injection**, wykonaniem kodu w **WebView** z dostępem do API Javy/Kotlina oraz obejściem izolacji komponentów przez **Intent Redirection**.
2. **Kodowanie wyjścia musi być dopasowane do kontekstu:** Encjowanie HTML neutralizuje XSS w `WebView` i API, parametryzacja `?` eliminuje SQLi w SQLite, a `IntentSanitizer` chroni granice IPC pomiędzy komponentami aplikacji.
3. **Obrona w głąb (*Defense in Depth*):** Połączenie lokalnej białej listy, bezpiecznej konfiguracji komponentów platformy Android oraz rygorystycznych schematów Pydantic po stronie backendu skutecznie blokuje zarówno błędy danych wejściowych, jak i próby nadużycia wyjścia.

---

## 8. Ściąga poleceń do szybkiego kopiowania (PowerShell)

```powershell
# 1. Start / przebudowa backendu API z endpointami M4
cd C:\Users\Michal\AndroidOwaspTop10Lab\server
docker compose up -d --build

# 2. Budowa i instalacja obu wariantów na emulatorze
cd C:\Users\Michal\AndroidOwaspTop10Lab\client
.\gradlew.bat installVulnerableDebug installSecureDebug

# 3. Podgląd logów SQLi / JS Bridge / Intent Redirection w Logcat (wariant vulnerable)
adb logcat -s OWASP_M4

# 4. Atak Intent Redirection przez ADB na nieeksportowany ekran M4InternalSecretActivity:
#    - vulnerable otworzy prywatną aktywność mimo exported="false"
adb shell am start -n pl.polsl.owasplab.vulnerable/pl.polsl.owasplab.m4_validation.M4RedirectTrampolineActivity --es extra_target_class pl.polsl.owasplab.m4_validation.M4InternalSecretActivity --es extra_attacker_note ADB_POC
#    - secure zablokuje wywołanie z zewnątrz błędem Permission Denial (exported="false")
adb shell am start -n pl.polsl.owasplab.secure/pl.polsl.owasplab.m4_validation.M4RedirectTrampolineActivity --es extra_target_class pl.polsl.owasplab.m4_validation.M4InternalSecretActivity --es extra_attacker_note ADB_POC

# 5. Test Path Traversal w API (podatny vs bezpieczny)
Invoke-RestMethod -Uri "http://localhost:8000/api/m4/unsecure/file-preview?filename=../../core/config.py"
curl.exe --cacert C:\Users\Michal\AndroidOwaspTop10Lab\server\certs\cert.pem "https://localhost:8443/api/m4/secure/file-preview?filename=../../core/config.py"

# 6. Test walidacji komentarza w API (HTTP 200 raw vs HTTP 422 / HTML escape)
Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/m4/unsecure/comment-preview -ContentType "application/json" -Body '{"author":"janek","comment":"<img src=x onerror=alert(1)>"}'
curl.exe -s --cacert C:\Users\Michal\AndroidOwaspTop10Lab\server\certs\cert.pem -X POST https://localhost:8443/api/m4/secure/comment-preview -H "Content-Type: application/json" --data-binary "@-"
```
