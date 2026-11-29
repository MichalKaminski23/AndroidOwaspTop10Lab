"""M3: Insecure Authentication/Authorization (Niezabezpieczone Uwierzytelnianie i Autoryzacja)."""

import secrets
import time
from fastapi import APIRouter, Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field

from core.config import LoginRequest, VALID_PASSWORD, security

router = APIRouter(prefix="/api/m3", tags=["M3 - Uwierzytelnianie i autoryzacja"])

# M3: użytkownicy, dokumenty (BOLA/IDOR), sesje oraz ochrona przed brute-force
M3_USERS: dict[str, dict[str, str]] = {
    "janek": {"password": "janek123", "role": "user", "full_name": "Jan Nowak"},
    "admin": {"password": VALID_PASSWORD, "role": "admin", "full_name": "Administrator Systemu"},
}
M3_DOCUMENTS: dict[int, dict[str, str | int]] = {
    101: {
        "doc_id": 101,
        "owner": "admin",
        "title": "Raport finansowy zarządu 2026",
        "classification": "POUFNE (tylko admin)",
        "content": "Budżet bezpieczeństwa: 450 000 PLN, konto rozliczeniowe: PL99 1020 3040 5060",
    },
    102: {
        "doc_id": 102,
        "owner": "janek",
        "title": "Umowa o pracę - Jan Nowak",
        "classification": "PRYWATNE (janek)",
        "content": "Stanowisko: Młodszy Specjalista IT, dział: Infrastruktura",
    },
    103: {
        "doc_id": 103,
        "owner": "admin",
        "title": "Rejestr kont uprzywilejowanych",
        "classification": "ŚCIŚLE TAJNE (admin)",
        "content": "Konta techniczne: k8s_cluster_admin, db_backup_operator",
    },
}
M3_WEAK_TOKENS: dict[str, dict[str, str]] = {}
M3_SECURE_SESSIONS: dict[str, dict[str, float | str]] = {}
M3_FAILED_ATTEMPTS: dict[str, list[float]] = {}
M3_MAX_FAILED_ATTEMPTS = 3
M3_LOCKOUT_SECONDS = 30
M3_SESSION_TTL_SECONDS = 900


class M3AdminActionRequest(BaseModel):
    action: str = Field(default="export_audit_logs", description="Nazwa operacji administracyjnej")


def _get_m3_weak_user(auth: HTTPAuthorizationCredentials | None) -> dict[str, str]:
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Brak nagłówka Authorization: Bearer.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    session = M3_WEAK_TOKENS.get(auth.credentials)
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Nieprawidłowy token M3 (zaloguj się najpierw).",
        )
    return session


def _get_m3_secure_session(auth: HTTPAuthorizationCredentials | None) -> dict[str, float | str]:
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Brak nagłówka Authorization: Bearer.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    session = M3_SECURE_SESSIONS.get(auth.credentials)
    if session is None or float(session["expires_at"]) <= time.time():
        M3_SECURE_SESSIONS.pop(auth.credentials, None)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Nieprawidłowy lub wygasły token sesji M3.",
        )
    return session


@router.post(
    "/unsecure/auth/login",
    summary="Podatne logowanie M3 (brak limitu prób, przewidywalny token)",
    description="Nie ogranicza błędnych logowań (brute-force) i wydaje deterministyczny token z widoczną rolą.",
)
def m3_unsecure_login(credentials: LoginRequest):
    user = M3_USERS.get(credentials.username)
    if user is None or user["password"] != credentials.password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Niepoprawny login lub hasło (brak limitu prób brute-force).",
        )

    weak_token = f"m3_weak_{credentials.username}_{user['role']}_2026"
    M3_WEAK_TOKENS[weak_token] = {
        "username": credentials.username,
        "role": user["role"],
        "full_name": user["full_name"],
    }
    return {
        "status": "Sukces",
        "username": credentials.username,
        "role": user["role"],
        "token": weak_token,
        "uwaga": "Podatny token o przewidywalnej strukturze bez limitu prób logowania.",
    }


@router.post(
    "/secure/auth/login",
    summary="Bezpieczne logowanie M3 (rate-limiting + losowy token)",
    description="Blokuje konto po 3 nieudanych próbach na 30 s i zwraca losowy kryptograficznie token powiązany z rolą po stronie serwera.",
)
def m3_secure_login(credentials: LoginRequest):
    now = time.time()
    recent_failures = [
        ts for ts in M3_FAILED_ATTEMPTS.get(credentials.username, [])
        if now - ts < M3_LOCKOUT_SECONDS
    ]
    if len(recent_failures) >= M3_MAX_FAILED_ATTEMPTS:
        retry_after = int(M3_LOCKOUT_SECONDS - (now - recent_failures[0])) + 1
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Konto '{credentials.username}' tymczasowo zablokowane po {M3_MAX_FAILED_ATTEMPTS} błędnych próbach. Spróbuj za {retry_after} s.",
            headers={"Retry-After": str(retry_after)},
        )

    user = M3_USERS.get(credentials.username)
    if user is None or user["password"] != credentials.password:
        recent_failures.append(now)
        M3_FAILED_ATTEMPTS[credentials.username] = recent_failures
        remaining = max(0, M3_MAX_FAILED_ATTEMPTS - len(recent_failures))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Niepoprawny login lub hasło. Pozostało prób przed blokadą: {remaining}.",
        )

    M3_FAILED_ATTEMPTS.pop(credentials.username, None)
    token = secrets.token_urlsafe(32)
    M3_SECURE_SESSIONS[token] = {
        "username": credentials.username,
        "role": user["role"],
        "full_name": user["full_name"],
        "expires_at": now + M3_SESSION_TTL_SECONDS,
    }
    return {
        "status": "Sukces",
        "username": credentials.username,
        "role": user["role"],
        "token": token,
        "expires_in": M3_SESSION_TTL_SECONDS,
        "informacja": "Wydano losowy token sesyjny z ochroną anty-brute-force po stronie serwera.",
    }


@router.get(
    "/unsecure/documents/{doc_id}",
    summary="Odczyt dokumentu z podatnością BOLA/IDOR (M3)",
    description="Sprawdza jedynie fakt zalogowania, ale NIE weryfikuje czy dokument należy do bieżącego użytkownika.",
)
def m3_unsecure_get_document(
    doc_id: int,
    auth: HTTPAuthorizationCredentials | None = Depends(security),
):
    session = _get_m3_weak_user(auth)
    doc = M3_DOCUMENTS.get(doc_id)
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Dokument {doc_id} nie istnieje.")
    return {
        "status": "Sukces (BOLA / IDOR!)",
        "requested_by": session["username"],
        "requested_role": session["role"],
        "document": doc,
        "warning": f"Użytkownik '{session['username']}' odczytał dokument właściciela '{doc['owner']}' bez weryfikacji uprawnień do obiektu!",
    }


@router.get(
    "/secure/documents/{doc_id}",
    summary="Bezpieczny odczyt dokumentu z weryfikacją własności (M3)",
    description="Weryfikuje przynależność dokumentu do zalogowanego użytkownika (lub roli admin) po stronie serwera.",
)
def m3_secure_get_document(
    doc_id: int,
    auth: HTTPAuthorizationCredentials | None = Depends(security),
):
    session = _get_m3_secure_session(auth)
    doc = M3_DOCUMENTS.get(doc_id)
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Dokument {doc_id} nie istnieje.")

    if doc["owner"] != session["username"] and session["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Odmowa dostępu (BOLA zablokowane): użytkownik '{session['username']}' nie jest właścicielem dokumentu #{doc_id}.",
        )

    return {
        "status": "Sukces",
        "requested_by": session["username"],
        "requested_role": session["role"],
        "document": doc,
    }


@router.post(
    "/unsecure/admin-action",
    summary="Akcja administracyjna podatna na eskalację uprawnień (M3)",
    description="Ufa nagłówkowi X-User-Role przesyłanemu przez klienta zamiast roli przypisanej na serwerze.",
)
def m3_unsecure_admin_action(
    payload: M3AdminActionRequest,
    x_user_role: str | None = Header(default=None, alias="X-User-Role"),
    auth: HTTPAuthorizationCredentials | None = Depends(security),
):
    session = _get_m3_weak_user(auth)
    effective_role = x_user_role or session["role"]
    if effective_role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Wymagana rola 'admin' (otrzymano '{effective_role}').",
        )
    return {
        "status": "Wykonano operację administracyjną (ESKALACJA UPRAWNIEŃ!)",
        "authenticated_user": session["username"],
        "server_role": session["role"],
        "trusted_client_header": x_user_role,
        "action": payload.action,
        "warning": "Serwer zaufał nagłówkowi X-User-Role: admin wysłanemu przez zwykłego użytkownika!",
    }


@router.post(
    "/secure/admin-action",
    summary="Bezpieczna akcja administracyjna z RBAC po stronie serwera (M3)",
    description="Ignoruje nagłówki klienta i weryfikuje rolę wyłącznie w sesji serwerowej.",
)
def m3_secure_admin_action(
    payload: M3AdminActionRequest,
    x_user_role: str | None = Header(default=None, alias="X-User-Role"),
    auth: HTTPAuthorizationCredentials | None = Depends(security),
):
    session = _get_m3_secure_session(auth)
    if session["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Odmowa dostępu (RBAC): użytkownik '{session['username']}' ma rolę '{session['role']}', wymagana rola 'admin' (nagłówek X-User-Role='{x_user_role}' zignorowany).",
        )
    return {
        "status": "Wykonano operację administracyjną",
        "authenticated_user": session["username"],
        "server_role": session["role"],
        "action": payload.action,
    }
