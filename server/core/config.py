"""Wspólne ustawienia środowiskowe, schematy bazowe i mechanizm Bearer."""

import os
from fastapi.security import HTTPBearer
from pydantic import BaseModel, Field

security = HTTPBearer(auto_error=False)

VALID_TOKEN = os.getenv("LAB_API_TOKEN", "jwt_lab_test_token_1234567890")
VALID_USERNAME = os.getenv("LAB_API_USERNAME", "admin")
VALID_PASSWORD = os.getenv("LAB_API_PASSWORD", "admin123")


class LoginRequest(BaseModel):
    username: str = Field(description="Nazwa użytkownika")
    password: str = Field(description="Hasło użytkownika")
