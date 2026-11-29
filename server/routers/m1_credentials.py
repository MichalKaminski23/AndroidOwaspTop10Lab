"""M1: Improper Credential Usage (Niewłaściwe Użycie Poświadczeń)."""

import os
import secrets
import time
from fastapi import APIRouter, Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials

from core.config import LoginRequest, VALID_PASSWORD, VALID_USERNAME, security

router = APIRouter(prefix="/api/m1", tags=["M1 - Poświadczenia"])

# M1: statyczny klucz API podatny na wyodrębnienie z pliku APK
STATIC_M1_API_KEY = os.getenv("LAB_M1_API_KEY", "owasp_lab_live_api_key_9f8a7b6c5d4e3f2a")
M1_TOKEN_TTL_SECONDS = 900
M1_DYNAMIC_TOKENS: dict[str, dict[str, float | str]] = {}


@router.post(
    "/session-token",
    summary="Wydanie dynamicznego tokenu sesji (M1)",
    description="Uwierzytelnia użytkownika i zwraca dynamiczny, krótkotrwały token Bearer.",
)
def issue_m1_session_token(credentials: LoginRequest):
    if credentials.username != VALID_USERNAME or credentials.password != VALID_PASSWORD:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Niepoprawne poświadczenia użytkownika.",
        )

    token = secrets.token_urlsafe(24)
    expires_at = time.time() + M1_TOKEN_TTL_SECONDS
    M1_DYNAMIC_TOKENS[token] = {
        "username": credentials.username,
        "expires_at": expires_at,
    }
    return {
        "status": "Sukces",
        "token": token,
        "token_type": "Bearer",
        "expires_in": M1_TOKEN_TTL_SECONDS,
        "uwaga": "Dynamiczny token wydany po uwierzytelnieniu (brak statycznego klucza w APK).",
    }


@router.delete(
    "/session-token",
    summary="Unieważnienie dynamicznego tokenu sesji (M1)",
    description="Usuwa aktywny token Bearer z pamięci serwera.",
)
def revoke_m1_session_token(
    auth: HTTPAuthorizationCredentials | None = Depends(security),
):
    if auth and auth.credentials in M1_DYNAMIC_TOKENS:
        del M1_DYNAMIC_TOKENS[auth.credentials]
        return {"status": "Sukces", "wiadomość": "Token sesyjny został unieważniony."}
    return {"status": "OK", "wiadomość": "Brak aktywnej sesji do unieważnienia."}


@router.get(
    "/unsecure-service-data",
    summary="Endpoint serwisowy ze statycznym X-API-Key (podatny wzorzec M1)",
    description="Akceptuje statyczny klucz API zaszyty w kodzie aplikacji podatnej.",
)
def get_m1_static_service_data(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    if x_api_key != STATIC_M1_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Brak poprawnego nagłówka X-API-Key.",
        )
    return {
        "status": "Sukces",
        "auth_method": "static_x_api_key",
        "environment": "lab-production",
        "internal_webhook": "https://internal.owasp.local/hooks/deploy",
        "service_tier": "admin-privileged",
        "ostrzeżenie": "Dostęp przyznany na podstawie statycznego klucza API wyodrębnialnego z APK!",
    }


@router.get(
    "/secure-service-data",
    summary="Endpoint serwisowy z dynamicznym tokenem Bearer (bezpieczny wzorzec M1)",
    description="Wymaga krótkotrwałego tokenu sesyjnego uzyskanego po logowaniu.",
)
def get_m1_secure_service_data(
    auth: HTTPAuthorizationCredentials | None = Depends(security),
):
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Brak nagłówka Authorization: Bearer.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    session = M1_DYNAMIC_TOKENS.get(auth.credentials)
    if session is None or float(session["expires_at"]) <= time.time():
        M1_DYNAMIC_TOKENS.pop(auth.credentials, None)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Nieprawidłowy lub wygasły token sesyjny.",
        )

    remaining = int(float(session["expires_at"]) - time.time())
    return {
        "status": "Sukces",
        "auth_method": "dynamic_bearer_session",
        "user": session["username"],
        "expires_in_sec": remaining,
        "service_tier": "user-scoped",
        "informacja": "Dostęp autoryzowany dynamicznym tokenem z serwera (brak kluczy w APK).",
    }
