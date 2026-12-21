"""Shared FastAPI dependencies: DB session, authentication, role checks, per-user rate limiting."""
from __future__ import annotations

import time
from collections import defaultdict, deque

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.security.auth import ROLE_RANK, decode_access_token
from database.connection import get_db
from database.models import User

bearer = HTTPBearer(auto_error=False)


def get_current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)) -> User:
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})
    if creds is None or creds.scheme.lower() != "bearer":
        raise unauthorized
    try:
        payload = decode_access_token(creds.credentials)
        user = db.get(User, int(payload["sub"]))
    except (jwt.PyJWTError, KeyError, ValueError):
        raise unauthorized from None
    if user is None or not user.is_active:
        raise unauthorized
    return user


def require_role(minimum: str):
    def checker(user: User = Depends(get_current_user)) -> User:
        if ROLE_RANK[user.role] < ROLE_RANK[minimum]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires {minimum} role")
        return user
    return checker


class SlidingWindowLimiter:
    """In-memory per-key limiter (single-process). Use a shared store (Redis) if you run several workers."""

    def __init__(self) -> None:
        self.hits: dict[str, deque] = defaultdict(deque)

    def check(self, key: str, limit: int, window: float = 60.0) -> int:
        """Record a hit; return 0 if allowed or the seconds to wait."""
        now = time.monotonic()
        q = self.hits[key]
        while q and now - q[0] > window:
            q.popleft()
        if len(q) >= limit:
            return int(window - (now - q[0])) + 1
        q.append(now)
        return 0

    def reset(self) -> None:
        self.hits.clear()


scan_limiter = SlidingWindowLimiter()
login_limiter = SlidingWindowLimiter()


def scan_rate_limit(user: User = Depends(require_role("viewer"))) -> User:
    wait = scan_limiter.check(f"scan:{user.id}", get_settings().scan_rate_limit_per_minute)
    if wait:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Scan rate limit exceeded", headers={"Retry-After": str(wait)})
    return user


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"
