"""Authentication and user administration."""
from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.api.deps import client_ip, get_current_user, login_limiter, require_role
from backend.schemas import LoginRequest, TokenResponse, UserCreate, UserOut
from backend.security.auth import create_access_token, hash_password, verify_password
from database.connection import get_db
from database.models import User

router = APIRouter(prefix="/api/auth", tags=["auth"])
LOG = logging.getLogger("phishing_soc.auth")
_DUMMY_HASH = hash_password("not-a-real-password")   # constant-time-ish handling for unknown emails


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    key = f"{client_ip(request)}:{email}"
    wait = login_limiter.check(key, limit=8, window=300)       # brute-force throttle (8 attempts / 5 min)
    if wait:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many login attempts", headers={"Retry-After": str(wait)})
    user = db.scalar(select(User).where(User.email == email))
    ok = verify_password(body.password, user.password_hash if user else _DUMMY_HASH)
    if not (user and ok and user.is_active):
        LOG.warning("failed login for %s from %s", email, client_ip(request))
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    login_limiter.hits.pop(key, None)
    token, ttl = create_access_token(user.id, user.role)
    return TokenResponse(access_token=token, expires_in=ttl, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user


@router.get("/users", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), user: User = Depends(require_role("analyst"))):
    """Analysts need the user list to assign investigations; only id/email/name/role are exposed."""
    return db.scalars(select(User).where(User.is_active.is_(True)).order_by(User.email)).all()


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(body: UserCreate, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    email = body.email.strip().lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "A user with this email already exists")
    u = User(email=email, full_name=body.full_name.strip(), password_hash=hash_password(body.password), role=body.role)
    db.add(u)
    db.commit()
    LOG.info("user %s created by %s (role=%s)", email, admin.email, body.role)
    return u
