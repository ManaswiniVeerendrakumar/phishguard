"""Password hashing (bcrypt), JWT access tokens and role checks."""
from __future__ import annotations

import time

import bcrypt
import jwt

from backend.config import get_settings

ALGORITHM = "HS256"
ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode()[:72], bcrypt.gensalt(rounds=12)).decode()


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode()[:72], password_hash.encode())
    except ValueError:
        return False


def create_access_token(user_id: int, role: str) -> tuple[str, int]:
    s = get_settings()
    ttl = s.access_token_minutes * 60
    now = int(time.time())
    return jwt.encode({"sub": str(user_id), "role": role, "iat": now, "exp": now + ttl}, s.secret_key, algorithm=ALGORITHM), ttl


def decode_access_token(token: str) -> dict:
    return jwt.decode(token, get_settings().secret_key, algorithms=[ALGORITHM])
