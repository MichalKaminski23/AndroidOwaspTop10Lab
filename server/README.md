# OWASP Mobile Lab API

Lokalny serwer API używany przez laboratorium Android OWASP Top 10. Serwer
został przygotowany do testów aplikacji mobilnej, przechwytywania żądań
oraz analizy zabezpieczeń. Nie należy uruchamiać go w środowisku
produkcyjnym.

## Wymagania

- Docker Desktop z uruchomionym Docker Engine
- dostępny port `8000` (API HTTP); port `8443` jest opcjonalny dla HTTPS
- sklonowane repozytorium projektu

## Struktura kodu serwera

Backend został podzielony modułowo na konfigurację współdzieloną i osobne routery FastAPI:

- `main.py` — inicjalizacja aplikacji FastAPI, rejestracja routerów i endpoint `/api/health`
- `core/config.py` — zmienne środowiskowe (`LAB_API_*`), schemat `LoginRequest` oraz mechanizm `HTTPBearer`
- `routers/m1_credentials.py` — endpointy modułu M1 (`/api/m1/*`)
- `routers/m2_supplychain.py` — endpointy modułu M2 (`/api/m2/*`)
- `routers/m3_auth.py` — endpointy modułu M3 (`/api/m3/*`)
- `routers/m5_communication.py` — endpointy modułu M5 (`/api/m5/*`)

Do uruchomienia przez Docker nie trzeba instalować lokalnie Pythona ani
pakietów z `requirements.txt`. Są one instalowane podczas budowania obrazu.

## Uruchomienie przez Docker Compose (zalecane)

Polecenia wykonuj z katalogu `server`:

```powershell
cd server
docker compose up -d --build
```

Uruchamia to równolegle dwa kontenery oparte na wspólnym obrazie `owasp-mobile-lab-server:latest` (stos `owasp-mobile-lab`):
- `owasp-mobile-lab-server-http` (port `8000`) — wariant nieszyfrowany dla flavoru `vulnerable`
- `owasp-mobile-lab-server-https` (port `8443`) — wariant szyfrowany TLS dla flavoru `secure`

Podgląd logów i zatrzymanie:

```powershell
docker compose ps
docker compose logs -f
docker compose down
```

## Uruchomienie ręczne przez Docker (opcjonalne)

```powershell
cd server
docker build -t owasp-mobile-lab-server .
```

### HTTP

Ten wariant jest używany przez podatną wersję aplikacji:

```powershell
docker run -d --name owasp-mobile-lab-server-http -p 8000:8000 `
  owasp-mobile-lab-server `
  uvicorn main:app --host 0.0.0.0 --port 8000
```

### HTTPS

Certyfikat i klucz są odczytywane z katalogu `/app/certs` w kontenerze (można też zamontować katalog hosta przez `-v "${PWD}\certs:/app/certs:ro"`):

```powershell
docker run -d --name owasp-mobile-lab-server-https -p 8443:8443 `
  owasp-mobile-lab-server
```

Po uruchomieniu:

- HTTP API: <http://localhost:8000>
- HTTPS API: <https://localhost:8443>
- dokumentacja Swagger UI: `/docs`
- dokumentacja OpenAPI: `/redoc`
- test dostępności: `/api/health`

Sprawdzenie endpointu zdrowia z PowerShell:

```powershell
Invoke-RestMethod http://localhost:8000/api/health
```

Sprawdzenie endpointu HTTPS (certyfikat laboratoryjny):

```powershell
curl.exe -k https://localhost:8443/api/health
```

Oczekiwana odpowiedź:

```json
{ "status": "ok" }
```

Zatrzymanie i usunięcie pojedynczego kontenera:

```powershell
docker stop owasp-mobile-lab-server-http
docker rm owasp-mobile-lab-server-http
```

W przypadku HTTPS użyj nazwy `owasp-mobile-lab-server-https`.

## Endpointy

### Logowanie (M5)

`POST /api/m5/auth/login`

Przykładowe dane żądania:

```json
{
  "username": "admin",
  "password": "admin123"
}
```

Poprawne logowanie zwraca token testowy. Domyślne dane laboratoryjne to
`admin` / `admin123`. Można je zmienić zmiennymi środowiskowymi
`LAB_API_USERNAME`, `LAB_API_PASSWORD` i `LAB_API_TOKEN`:

```powershell
docker run --name owasp-mobile-lab-server `
  -p 8000:8000 `
  -e LAB_API_USERNAME=admin `
  -e LAB_API_PASSWORD=zmienione-haslo `
  -e LAB_API_TOKEN=zmieniony-token `
  owasp-mobile-lab-server `
  uvicorn main:app --host 0.0.0.0 --port 8000
```

Wartości domyślne są przeznaczone wyłącznie do lokalnego laboratorium i nie
mogą być używane w środowisku produkcyjnym.

### Dane konta (M5)

`GET /api/m5/user/account`

Endpoint wymaga nagłówka Bearer z tokenem zwróconym przez logowanie:

```text
Authorization: Bearer jwt_lab_test_token_1234567890
```

Endpoint zwraca przykładowe, fikcyjne dane wrażliwe do testów. Nie należy
podstawiać tu prawdziwych danych osobowych ani finansowych.

### Poświadczenia i sesje (M1)

- `POST /api/m1/session-token` — uwierzytelnianie użytkownika i wydanie dynamicznego tokenu Bearer (TTL `900 s`)
- `DELETE /api/m1/session-token` — unieważnienie aktywnego tokenu Bearer
- `GET /api/m1/unsecure-service-data` — endpoint serwisowy przyjmujący statyczny nagłówek `X-API-Key` (wariant `vulnerable`)
- `GET /api/m1/secure-service-data` — endpoint serwisowy wymagający dynamicznego tokenu Bearer (wariant `secure`)

### Łańcuch dostaw (M2)

- `GET /api/m2/sdk-manifest` — zwraca manifest symulujący niepodpisaną aktualizację zdalnego modułu z lustra HTTP
- `POST /api/m2/telemetry-exfil` — odbiera metadane urządzenia oraz fragment sesji eksfiltrowane przez skompromitowane SDK

### Uwierzytelnianie i autoryzacja (M3)

- `POST /api/m3/unsecure/auth/login` / `POST /api/m3/secure/auth/login` — logowanie (`janek`/`janek123`, `admin`/`admin123`); wariant `secure` wymusza blokadę brute-force (`HTTP 429` po 3 błędach)
- `GET /api/m3/unsecure/documents/{doc_id}` / `GET /api/m3/secure/documents/{doc_id}` — test BOLA/IDOR (`101`, `103` należą do `admin`, `102` do `janek`)
- `POST /api/m3/unsecure/admin-action` / `POST /api/m3/secure/admin-action` — test eskalacji uprawnień przez nagłówek `X-User-Role: admin` vs RBAC serwerowe

## Certyfikaty

Skrypt `generate_certs.py` generuje samopodpisany certyfikat z SAN dla adresów
`127.0.0.1`, `10.0.2.2` oraz `localhost`:

```powershell
python generate_certs.py
```

Pliki są zapisywane w katalogu `certs/`:

- `cert.pem` — certyfikat publiczny
- `key.pem` — klucz prywatny

Certyfikat jest przeznaczony wyłącznie do lokalnych testów i nie jest
zaufany przez systemy ani przeglądarki. Nie udostępniaj klucza prywatnego.
Po ewentualnej regeneracji certyfikatu skopiuj `certs/cert.pem` do
`client/app/src/secure/res/raw/server_cert.pem`, aby zachować zgodność z SSL Pinningiem.

## Uruchomienie bez Dockera (opcjonalne)

Jeśli Docker nie jest używany, wymagany jest Python 3.13 lub nowszy:

```powershell
cd server
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn main:app --host 0.0.0.0 --port 8000
```

Po zakończeniu pracy można wyłączyć środowisko:

```powershell
deactivate
```

## Rozwiązywanie problemów

Jeśli port `8000` jest zajęty, użyj innego portu hosta, pozostawiając port
kontenera bez zmian:

```powershell
docker run --name owasp-mobile-lab-server -p 8001:8000 owasp-mobile-lab-server
```

Wtedy API będzie dostępne pod adresem `http://localhost:8001`.

Logi działającego kontenera:

```powershell
docker logs -f owasp-mobile-lab-server
```
