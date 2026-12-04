"""Authentication routes. Tokens are bearer JWTs; logout is client-side (see README limitations)."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, EmailStr, Field
from pymongo.errors import DuplicateKeyError
from pymongo.database import Database

from app.api.deps import envelope, get_current_user, public_user
from app.core.errors import AppError, conflict
from app.core.security import create_access_token, hash_password, login_limiter, signup_limiter, verify_password
from app.db.mongo import get_db, serialize

router = APIRouter(prefix="/auth", tags=["auth"])

# Used to keep response timing similar when the email does not exist.
_DUMMY_HASH = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$8eCGtNl9oL3GhiK0pqgKq+4lAGeWgZF6TJ9rP0x4l3Q"
MIN_PASSWORD_LENGTH = 8


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class SignupRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)


@router.post("/signup", summary="Create an account")
def signup(payload: SignupRequest, request: Request, db: Database = Depends(get_db)) -> dict:
    email = str(payload.email).lower()
    client = request.client.host if request.client else "unknown"
    retry = signup_limiter.check(client)
    if retry is not None:
        raise AppError(429, "rate_limited", "Too many sign-up attempts. Wait a minute and try again.",
                       headers={"Retry-After": str(int(retry) + 1)})

    now = datetime.now(timezone.utc)
    user = {
        "email": email,
        "password_hash": hash_password(payload.password),
        "status": "active",
        "created_at": now,
        "last_login_at": now,
    }
    try:
        result = db.users.insert_one(user)
    except DuplicateKeyError:
        raise conflict("An account with this email already exists.", "email_exists") from None

    user["_id"] = result.inserted_id
    token = create_access_token(str(result.inserted_id))
    return envelope({
        "access_token": token,
        "token_type": "bearer",
        "user": public_user(serialize(user)),
    })


@router.post("/login", summary="Sign in and receive an access token")
def login(payload: LoginRequest, request: Request, db: Database = Depends(get_db)) -> dict:
    client = request.client.host if request.client else "unknown"
    retry = login_limiter.check(f"{client}:{payload.email.lower()}")
    if retry is not None:
        raise AppError(429, "rate_limited", "Too many sign-in attempts. Wait a minute and try again.",
                       headers={"Retry-After": str(int(retry) + 1)})

    user = db.users.find_one({"email": payload.email.lower()})
    if not user:
        verify_password(payload.password, _DUMMY_HASH)
        raise AppError(401, "invalid_credentials", "Email or password is incorrect.")
    if user.get("status") != "active" or not verify_password(payload.password, user["password_hash"]):
        raise AppError(401, "invalid_credentials", "Email or password is incorrect.")

    user_id = str(user["_id"])
    db.users.update_one({"_id": user["_id"]}, {"$set": {"last_login_at": datetime.now(timezone.utc)}})
    token = create_access_token(user_id)
    return envelope({"access_token": token, "token_type": "bearer", "user": public_user(serialize(user))})


@router.post("/logout", summary="Sign out (client discards the token)")
def logout(_: dict = Depends(get_current_user)) -> dict:
    return envelope({"signed_out": True})


@router.get("/me", summary="Current user profile")
def me(user: dict = Depends(get_current_user)) -> dict:
    return envelope(public_user(user))
