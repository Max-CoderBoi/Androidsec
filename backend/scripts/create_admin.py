"""Create an AndroidSec account without a hardcoded password.

Usage (from backend/ with the venv active):
  python -m scripts.create_admin                 # prompts securely for email and password
  ADMIN_EMAIL=a@b.c ADMIN_PASSWORD=... python -m scripts.create_admin --non-interactive
"""

import argparse
import getpass
import os
import sys
from datetime import datetime, timezone

from app.core.security import hash_password
from app.db.mongo import ensure_indexes, get_db

MIN_PASSWORD_LENGTH = 8


def main() -> int:
    parser = argparse.ArgumentParser(description="Create an AndroidSec user.")
    parser.add_argument("--non-interactive", action="store_true", help="Read ADMIN_EMAIL and ADMIN_PASSWORD from env.")
    args = parser.parse_args()

    if args.non_interactive:
        email = os.environ.get("ADMIN_EMAIL", "")
        password = os.environ.get("ADMIN_PASSWORD", "")
    else:
        email = input("Email: ").strip()
        password = getpass.getpass("Password (min 8 characters): ")
        if password != getpass.getpass("Repeat password: "):
            print("Passwords do not match.", file=sys.stderr)
            return 1

    email = email.strip().lower()
    if "@" not in email or len(email) > 254:
        print("A valid email address is required.", file=sys.stderr)
        return 1
    if len(password) < MIN_PASSWORD_LENGTH:
        print(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.", file=sys.stderr)
        return 1

    db = get_db()
    ensure_indexes(db)
    if db.users.find_one({"email": email}):
        print("A user with this email already exists.", file=sys.stderr)
        return 1
    db.users.insert_one({
        "email": email, "password_hash": hash_password(password),
        "status": "active", "created_at": datetime.now(timezone.utc), "last_login_at": None,
    })
    print(f"Created user {email}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
