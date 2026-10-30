# OWASP Mobile Lab API

Lokalny serwer API używany przez laboratorium Android OWASP Top 10. Serwer
został przygotowany do testów aplikacji mobilnej, przechwytywania żądań
oraz analizy zabezpieczeń. Nie należy uruchamiać go w środowisku
produkcyjnym.

## Wymagania

- Docker Desktop z uruchomionym Docker Engine
- dostępny port `8000` (API HTTP); port `8443` jest opcjonalny dla HTTPS
- sklonowane repozytorium projektu

Do uruchomienia przez Docker nie trzeba instalować lokalnie Pythona ani
pakietów z `requirements.txt`. Są one instalowane podczas budowania obrazu.

## Uruchomienie przez Dockerfile

Polecenia wykonuj z katalogu `server`:

```powershell
cd server
docker build -t owasp-mobile-lab-server .
docker run -d --name owasp-mobile-lab-server -p 8443:8443 -v "${PWD}:/app" owasp-mobile-lab-server
```

Certyfikat i klucz są odczytywane z katalogu `certs/` zamontowanego jako
`/app/certs` w kontenerze. Jeśli uruchamiasz Uvicorn ręcznie, użyj pełnych
ścieżek:

```powershell
docker run -d --name owasp-mobile-lab-server -p 8443:8443 -v "${PWD}:/app" `
  owasp-mobile-lab-server uvicorn main:app --host 0.0.0.0 --port 8443 `
  --ssl-keyfile /app/certs/key.pem --ssl-certfile /app/certs/cert.pem --reload
```

Po uruchomieniu:

- API: <http://localhost:8000>
- dokumentacja Swagger UI (opisy po polsku): <http://localhost:8000/docs>
- dokumentacja OpenAPI: <http://localhost:8000/redoc>
- test dostępności: <http://localhost:8000/api/health>

Sprawdzenie endpointu zdrowia z PowerShell:

```powershell
Invoke-RestMethod http://localhost:8000/api/health
```

Oczekiwana odpowiedź:

```json
{"status":"ok"}
```

Zatrzymanie i usunięcie kontenera:

```powershell
docker stop owasp-mobile-lab-server
docker rm owasp-mobile-lab-server
```

## Endpointy

### Logowanie

`POST /api/auth/login`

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
  owasp-mobile-lab-server
```

Wartości domyślne są przeznaczone wyłącznie do lokalnego laboratorium i nie
mogą być używane w środowisku produkcyjnym.

### Dane konta

`GET /api/user/account`

Endpoint wymaga nagłówka Bearer z tokenem zwróconym przez logowanie:

```text
Authorization: Bearer jwt_lab_test_token_1234567890
```

Endpoint zwraca przykładowe, fikcyjne dane wrażliwe do testów. Nie należy
podstawiać tu prawdziwych danych osobowych ani finansowych.

## Certyfikaty

Skrypt `generate_certs.py` generuje samopodpisany certyfikat dla adresu
emulatora Android `10.0.2.2`:

```powershell
python generate_certs.py
```

Pliki są zapisywane w katalogu `certs/`:

- `cert.pem` — certyfikat publiczny
- `key.pem` — klucz prywatny

Certyfikat jest przeznaczony wyłącznie do lokalnych testów i nie jest
zaufany przez systemy ani przeglądarki. Nie udostępniaj klucza prywatnego.

### NOWE: certyfikat zaufany lokalnie przez `mkcert`

Aby usunąć ostrzeżenie „Niezabezpieczona” w przeglądarce podczas pracy
z `https://localhost:8443`, można wygenerować lokalnie zaufany certyfikat
narzędziem `mkcert`:

```powershell
winget install FiloSottile.mkcert
mkcert -install

cd C:\Users\Michal\AndroidOwaspTop10Lab\server
mkcert -cert-file certs\cert.pem -key-file certs\key.pem `
  localhost 127.0.0.1 10.0.2.2
```

Polecenie `mkcert -install` dodaje lokalny urząd certyfikacji do zaufanych
certyfikatów systemu Windows. Po wygenerowaniu certyfikatów przebuduj obraz
i uruchom kontener:

```powershell
docker build -t owasp-mobile-lab-server .
docker rm -f owasp-mobile-lab-server 2>$null
docker run -d --name owasp-mobile-lab-server -p 8443:8443 `
  -v "${PWD}:/app" owasp-mobile-lab-server
```

Następnie otwórz `https://localhost:8443/docs`. Ta konfiguracja jest
przeznaczona wyłącznie do lokalnego środowiska testowego. Nie udostępniaj
pliku `certs\key.pem`.

Obecny `Dockerfile` uruchamia Uvicorn w trybie HTTPS na porcie `8443`,
korzystając z `/app/certs/key.pem` i `/app/certs/cert.pem`. Aby uruchomić
wariant HTTP, nadpisz polecenie kontenera:

```powershell
docker run --name owasp-mobile-lab-server -p 8000:8000 `
  owasp-mobile-lab-server uvicorn main:app --host 0.0.0.0 --port 8000
```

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
