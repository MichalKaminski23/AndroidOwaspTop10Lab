"""M4: Insufficient Input/Output Validation (Brak walidacji danych wejściowych i wyjściowych)."""

import html
import re
from fastapi import APIRouter, HTTPException, Query, Response, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/m4", tags=["M4 - Walidacja wejścia i wyjścia"])

M4_SANDBOX_FILES: dict[str, str] = {
    "regulamin.txt": "Regulamin laboratorium OWASP Mobile Top 10 (plik publiczny).",
    "pomoc.txt": "Instrukcja użytkownika: wprowadź poprawną nazwę autora (a-z, 0-9, _, ., -).",
}
M4_SIMULATED_SENSITIVE_PATHS: dict[str, str] = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\napp:x:1000:1000::/app:/sbin/nologin",
    "core/config.py": "[SYMULACJA WYCIEKU] LAB_API_PASSWORD='admin123', LAB_API_TOKEN='jwt_lab_test_token_1234567890'",
}
M4_SAFE_FILENAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")


class M4UnsecureCommentRequest(BaseModel):
    author: str = Field(default="", description="Brak walidacji formatu i długości")
    comment: str = Field(default="", description="Brak sanityzacji / kodowania wyjścia")


class M4SecureCommentRequest(BaseModel):
    author: str = Field(
        min_length=2,
        max_length=32,
        pattern=r"^[a-zA-Z0-9_.-]+$",
        description="Dozwolone wyłącznie znaki alfanumeryczne oraz _, ., - (2–32 znaki)",
    )
    comment: str = Field(
        min_length=1,
        max_length=200,
        description="Komentarz o długości 1–200 znaków",
    )


@router.post(
    "/unsecure/comment-preview",
    summary="Podatny podgląd komentarza M4 (brak walidacji wejścia i kodowania wyjścia)",
    description="Akceptuje dowolne znaki specjalne (w tym payloady SQLi/XSS) i zwraca niezakodowany HTML.",
)
def m4_unsecure_comment_preview(payload: M4UnsecureCommentRequest):
    rendered_html = (
        f"<div class='comment'><strong>{payload.author}</strong>: {payload.comment}</div>"
    )
    return {
        "status": "Odbito surowe dane bez walidacji (XSS / brak Input-Output Validation!)",
        "author": payload.author,
        "comment": payload.comment,
        "rendered_html": rendered_html,
        "warning": "Serwer nie zwalidował pola author (akceptuje np. apostrofy SQLi) ani nie zakodował HTML w comment.",
    }


@router.post(
    "/secure/comment-preview",
    summary="Bezpieczny podgląd komentarza M4 (whitelist Pydantic + HTML escaping)",
    description="Wymusza ścisłą białą listę znaków na wejściu oraz koduje znaki HTML na wyjściu.",
)
def m4_secure_comment_preview(payload: M4SecureCommentRequest, response: Response):
    cleaned_comment = "".join(
        ch for ch in payload.comment.strip() if ch == "\n" or ord(ch) >= 32
    )
    if not cleaned_comment:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Komentarz nie może składać się wyłącznie ze znaków sterujących.",
        )

    safe_author = html.escape(payload.author, quote=True)
    safe_comment = html.escape(cleaned_comment, quote=True)
    rendered_html = (
        f"<div class='comment'><strong>{safe_author}</strong>: {safe_comment}</div>"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    return {
        "status": "Zwalidowano wejście i zakodowano wyjście (Input/Output Validation OK)",
        "author": safe_author,
        "comment_encoded": safe_comment,
        "rendered_html": rendered_html,
    }


@router.get(
    "/unsecure/comment-html",
    response_class=HTMLResponse,
    summary="Podatne odbicie HTML (Reflected XSS) do testów w przeglądarce / Burp Suite",
)
def m4_unsecure_comment_html(
    author: str = Query(default="janek"),
    comment: str = Query(default="<script>alert('XSS')</script>"),
):
    return HTMLResponse(
        content=f"<html><body><h3>Podgląd M4 (PODATNY)</h3><p><b>{author}</b>: {comment}</p></body></html>"
    )


@router.get(
    "/unsecure/file-preview",
    summary="Podatny odczyt pliku M4 (Path Traversal)",
    description="Brak kanonizacji i białej listy nazw plików pozwala symulować ucieczkę poza katalog (../).",
)
def m4_unsecure_file_preview(filename: str = Query(default="regulamin.txt")):
    if filename in M4_SANDBOX_FILES:
        return {"filename": filename, "content": M4_SANDBOX_FILES[filename]}

    normalized = filename.replace("\\", "/").lstrip("/")
    while normalized.startswith("../"):
        normalized = normalized[3:]

    if ".." in filename and normalized in M4_SIMULATED_SENSITIVE_PATHS:
        return {
            "status": "WYKRYTO PATH TRAVERSAL!",
            "requested_filename": filename,
            "resolved_target": normalized,
            "content": M4_SIMULATED_SENSITIVE_PATHS[normalized],
            "warning": "Brak walidacji sekwencji '../' umożliwił odczyt zasobu spoza dozwolonego katalogu!",
        }

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Nie znaleziono pliku '{filename}'.",
    )


@router.get(
    "/secure/file-preview",
    summary="Bezpieczny odczyt pliku M4 (whitelist nazw + blokada Path Traversal)",
    description="Odrzuca ścieżki zawierające '/', '\\' lub '..' i dopuszcza wyłącznie znane pliki z białej listy.",
)
def m4_secure_file_preview(filename: str = Query(default="regulamin.txt")):
    if ".." in filename or "/" in filename or "\\" in filename or not M4_SAFE_FILENAME_RE.fullmatch(filename):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Odrzucono nieprawidłową nazwę pliku (ochrona przed Path Traversal).",
        )

    if filename not in M4_SANDBOX_FILES:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Plik '{filename}' nie znajduje się na liście dozwolonych zasobów.",
        )

    return {
        "status": "Sukces",
        "filename": filename,
        "content": M4_SANDBOX_FILES[filename],
    }
