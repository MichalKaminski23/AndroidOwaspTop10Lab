from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
import os

app = FastAPI(
    title="OWASP Mobile Lab API",
    description=("Lokalne środowisko testowe do badań nad bezpieczeństwem aplikacji mobilnych."),
    version="1.0.0",
)

security = HTTPBearer(auto_error=False)

VALID_TOKEN = os.getenv("LAB_API_TOKEN", "jwt_lab_test_token_1234567890")
VALID_USERNAME = os.getenv("LAB_API_USERNAME", "admin")
VALID_PASSWORD = os.getenv("LAB_API_PASSWORD", "admin123")


class LoginRequest(BaseModel):
    username: str = Field(description="Nazwa użytkownika")
    password: str = Field(description="Hasło użytkownika")


@app.post(
    "/api/auth/login",
    summary="Logowanie użytkownika",
    description="Sprawdza dane logowania i zwraca testowy token dostępu.",
    response_description="Wynik logowania z tokenem dostępu",
    tags=["Autoryzacja"],
)
def login(credentials: LoginRequest):
    """
    Punkt końcowy logowania:
    - Wersja podatna aplikacji przesyła dane otwartym tekstem przez HTTP.
    - Wersja zabezpieczona komunikuje się przez HTTPS z przypiętym certyfikatem.
    """
    if credentials.username == VALID_USERNAME and credentials.password == VALID_PASSWORD:
        return {"status": "Sukces", "token": VALID_TOKEN, "wiadomość": "Zalogowano pomyślnie."}
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Niepoprawny login lub hasło.")


@app.get(
    "/api/user/account",
    summary="Pobranie danych konta",
    description="Zwraca przykładowe dane konta po poprawnej autoryzacji.",
    response_description="Przykładowe dane konta użytkownika",
    tags=["Dane użytkownika"],
)
def get_account_details(
    auth: HTTPAuthorizationCredentials | None = Depends(security),
):
    """
    Punkt końcowy wrażliwych danych:
    Służy do testowania przechwytywania tokenów i manipulacji nagłówkami w Burp Suite.
    """
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Brak nagłówka autoryzacji.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if auth.credentials != VALID_TOKEN:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Brak uprawnień lub nieprawidłowy token.",
        )
    return {
        "właściciel": "Jan Kowalski",
        "pesel": "0000000000",
        "numer konta": "PL 00 1111 2222 3333 4444 5555 6666",
        "saldo": 2115.50,
    }


@app.get(
    "/api/health",
    summary="Sprawdzenie stanu serwera",
    description="Sprawdza, czy serwer API jest dostępny.",
    response_description="Aktualny stan serwera",
    tags=["Status serwera"],
)
def health_check():
    """Weryfikacja dostępności serwera."""
    return {"status": "ok"}


# -----BEGIN CERTIFICATE-----
# MIIDDjCCAfagAwIBAgIUUxl234+Q9IO+242/8hi0aFe2xPEwDQYJKoZIhvcNAQEL
# BQAwLjESMBAGA1UEAwwJMTI3LjAuMC4xMRgwFgYDVQQKDA9PV0FTUCBMYWIgTG9j
# YWwwHhcNMjYxMDMwMjM0NTM0WhcNMjcxMDMwMjM0NTM0WjAuMRIwEAYDVQQDDAkx
# MjcuMC4wLjExGDAWBgNVBAoMD09XQVNQIExhYiBMb2NhbDCCASIwDQYJKoZIhvcN
# AQEBBQADggEPADCCAQoCggEBAMsrTemYYKheZx/wFNUxC5TesFjnsrSSK8NIL8jC
# X94FocoUgGfqhKMRF5iwSxunYe5xiUO9ggJBMR6i1wjdjLGmntgTknsd9hw2J7xW
# j3qABhCNRZeHSYTK16FB7+vLwKHx9c3p13GFGJDUhivkTMijiUnKKL7VZgOgpzHn
# EPLVntRq8Lt+b/Hc9Ms9M0KrbViElHPHya1TI83MQBFPq6ssnQaI8Seb9C1fDk4F
# eYUdt6HuZazSMxYg67yiT+9jGKKAPMM7uD1aN2mXpr2RPu0ndRNUgcj8YPsqI96d
# MD6L+zzxoOOLe2v8xtTNZkKpcwlQMR5WBHS8cudoA48NNBcCAwEAAaMkMCIwIAYD
# VR0RBBkwF4cEfwAAAYcECgACAoIJbG9jYWxob3N0MA0GCSqGSIb3DQEBCwUAA4IB
# AQAdp/7VAxohIIuwDT4FDQOPHcbhCpT2DxvqmOtQ7BIyIyJAlPFPV5rAENm44Dis
# AjOcjGpB5q6xl7xnYYTxgF4lVpaw5QraS/+jVjxzRTMz0JAiwDSCWTq/m7jc2Z5K
# IzwIt12cX5kCvGnaW6YPLI6d7a4SyRIDMpG9RHpc6CDaTXsGM/rKh+BJIxtNn7r7
# C9p2ibIE/51iBouCIB4Ol9F33cD54LSJUeVBVbIBoZ5RXYvY9eEYWBlHwn1k2ZkW
# RDZPE1L+ifHqmjg2GdBoh2DdJom5Xrrxw2wWQzD3nWrbjhqVIuVX9KNDrqkT5b5l
# pGV7hWYrED8eTzPvpMKvbR1C
# -----END CERTIFICATE-----

# -----BEGIN CERTIFICATE-----
# MIIDCDCCAfCgAwIBAgIUFr6c7PmqcV9DUVvoe1AhthsorxYwDQYJKoZIhvcNAQEL
# BQAwLjESMBAGA1UEAwwJMTI3LjAuMC4xMRgwFgYDVQQKDA9PV0FTUCBMYWIgTG9j
# YWwwHhcNMjYxMDMwMjAzNDUyWhcNMjcxMDMwMjAzNDUyWjAuMRIwEAYDVQQDDAkx
# MjcuMC4wLjExGDAWBgNVBAoMD09XQVNQIExhYiBMb2NhbDCCASIwDQYJKoZIhvcN
# AQEBBQADggEPADCCAQoCggEBAKWI4K8Jx0i4WOO6AgHY8uojXCx8b9OZE26L7cU1
# d6MHu15Qc8hhvy22/Y5Q23OfITOFa+B7PQoCeQHHDgH7hr7yRQwWzg7oa11nNDIm
# e1sKQi609dNXNT3kJ4egN79NV9dzRgE49jxmFlUUFv/fUU5xvRhDRxiF8037yvM3
# 8nENdBSQdkqsWHUEVhbrcrM2OzaaXheu7xmKLOe/XZTJqBx37CefaqYrb4fxFB3q
# 3usktbOfxt0qRLvWzWE0LjU+qmrma63UNRNKMMUe0kePZILesFwHeLMN/J7AnQkV
# FoRhEUEEJL0NqRupfQQKuUw7lThYdWbHzbssvKRmmGVIqaUCAwEAAaMeMBwwGgYD
# VR0RBBMwEYcEfwAAAYIJbG9jYWxob3N0MA0GCSqGSIb3DQEBCwUAA4IBAQCbrHfu
# Se5n52offjlaYfwaIRWQhAPjFF0nBSzYYHnu2wmJe1HvEtx/VBcTtWcX/jSftS/a
# oHIXS7enWeVfo3OLnMjvFhv+971omywE60eYlCvZBPzr2O64c/21fSkj2ij2+8nm
# Yk1vXcsFW+xtvr+T5i5UzvF4Wu8hugxBnYTn7UMcLlqxpxG6WDs4WjhnEL7LhRP4
# B/FuZzKztBTlPCshw4A3d/oGfjTsJH007E4IwI33wFEjbdppgt5p2IJNcHQq3TsS
# 3h9pSpFQ43CjGE+zSMbBoYNN8xtHc4tRWGvnC9RzT5vqYjqfng4eXESayCjncPGx
# NJRsEWZbP0YdcEDm
# -----END CERTIFICATE-----
