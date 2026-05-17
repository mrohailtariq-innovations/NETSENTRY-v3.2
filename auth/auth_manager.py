"""
auth/auth_manager.py
─────────────────────────────────────────────────────────────────────────────
Authentication Manager — Production Security
Author  : NetSentry v3.2 — M.Rohail 043

SECURITY FEATURES:
  ✔ bcrypt password hashing (industry standard, salted automatically)
  ✔ Timing-safe password comparison (prevents timing attacks)
  ✔ Account lockout after 5 failed attempts
  ✔ Input validation before any DB operation
  ✔ Secure session token generation (secrets module)
  ✔ Passwords NEVER stored or logged in plain text
─────────────────────────────────────────────────────────────────────────────
"""

import bcrypt
import secrets
import re
from auth.database import (
    create_user,
    get_user_by_username,
    get_user_by_email,
    update_last_login,
    increment_failed_attempts,
    is_account_locked,
)


# ──────────────────────────────────────────────────────────────────────────────
#  INPUT VALIDATORS
# ──────────────────────────────────────────────────────────────────────────────

def validate_username(username: str) -> tuple[bool, str]:
    """
    Username rules:
      - 3 to 20 characters
      - Only letters, numbers, underscore
      - No spaces, no special chars
    """
    if not username:
        return False, "Username cannot be empty."
    if len(username) < 3:
        return False, "Username must be at least 3 characters."
    if len(username) > 20:
        return False, "Username cannot exceed 20 characters."
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        return False, "Username can only contain letters, numbers, and underscore."
    return True, ""


def validate_email(email: str) -> tuple[bool, str]:
    """Basic email format validation."""
    if not email:
        return False, "Email cannot be empty."
    pattern = r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
    if not re.match(pattern, email):
        return False, "Invalid email format."
    if len(email) > 100:
        return False, "Email too long."
    return True, ""


def validate_password(password: str) -> tuple[bool, str]:
    """
    Password strength rules:
      - Minimum 8 characters
      - At least one uppercase letter
      - At least one lowercase letter
      - At least one digit
      - At least one special character
    These rules prevent weak passwords that are easily guessed.
    """
    if not password:
        return False, "Password cannot be empty."
    if len(password) < 8:
        return False, "Password must be at least 8 characters."
    if len(password) > 128:
        return False, "Password too long."
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r'\d', password):
        return False, "Password must contain at least one number."
    if not re.search(r'[!@#$%^&*(),.?":{}|<>_\-]', password):
        return False, "Password must contain at least one special character (!@#$%^&* etc)."
    return True, ""


# ──────────────────────────────────────────────────────────────────────────────
#  REGISTRATION
# ──────────────────────────────────────────────────────────────────────────────

def register_user(username: str, email: str, password: str) -> tuple[bool, str]:
    """
    Registers a new user securely.

    Process:
      1. Validate all inputs
      2. Check username/email not taken
      3. Hash password with bcrypt (auto-salted)
      4. Store hash in database (NEVER the plain password)

    Returns: (success: bool, message: str)
    """
    # Step 1: Validate inputs
    ok, msg = validate_username(username.strip())
    if not ok:
        return False, msg

    ok, msg = validate_email(email.strip().lower())
    if not ok:
        return False, msg

    ok, msg = validate_password(password)
    if not ok:
        return False, msg

    # Step 2: Check if username already taken
    if get_user_by_username(username.strip()):
        return False, "Username already taken. Choose another."

    # Step 3: Check if email already registered
    if get_user_by_email(email.strip().lower()):
        return False, "Email already registered. Try logging in."

    # Step 4: Hash password with bcrypt
    # bcrypt automatically generates a random salt — no need to manage salt manually
    # work factor=12 means 2^12 iterations — strong but not too slow
    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=12)
    ).decode("utf-8")

    # Step 5: Store in database (only the hash, NEVER plain password)
    success = create_user(
        username=username.strip(),
        email=email.strip().lower(),
        password_hash=password_hash
    )

    if success:
        return True, "Account created successfully! Please login."
    else:
        return False, "Registration failed. Please try again."


# ──────────────────────────────────────────────────────────────────────────────
#  LOGIN
# ──────────────────────────────────────────────────────────────────────────────

def login_user(username: str, password: str) -> tuple[bool, str, dict | None]:
    """
    Authenticates a user securely.

    Process:
      1. Validate inputs (prevent empty/garbage)
      2. Check account lockout (brute-force protection)
      3. Fetch user from DB
      4. Compare password with bcrypt (timing-safe)
      5. Update login timestamp on success
      6. Increment failed counter on failure

    Returns: (success: bool, message: str, user_data: dict | None)
    """
    # Step 1: Basic input check
    if not username or not password:
        return False, "Username and password are required.", None

    username = username.strip()

    # Step 2: Check if account is locked
    locked, lock_msg = is_account_locked(username)
    if locked:
        return False, lock_msg, None

    # Step 3: Fetch user
    user = get_user_by_username(username)

    # SECURITY NOTE: If user not found, we still run bcrypt on a dummy hash.
    # This prevents TIMING ATTACKS where attacker can tell if username exists
    # by measuring how long the login takes.
    dummy_hash = "$2b$12$invalidhashfortimingprotectiononly123456789012"

    if user is None:
        # Run dummy comparison to waste same amount of time
        bcrypt.checkpw(password.encode("utf-8"), dummy_hash.encode("utf-8"))
        return False, "Invalid username or password.", None

    # Step 4: Check if account is active
    if not user["is_active"]:
        return False, "Account deactivated. Contact support.", None

    # Step 5: Timing-safe password comparison
    password_matches = bcrypt.checkpw(
        password.encode("utf-8"),
        user["password_hash"].encode("utf-8")
    )

    if not password_matches:
        # Increment failed attempts (may lock account)
        attempts = increment_failed_attempts(username)
        remaining = max(0, 5 - attempts)
        if remaining > 0:
            return False, f"Invalid password. {remaining} attempt(s) remaining.", None
        else:
            return False, "Too many failed attempts. Account locked for 15 minutes.", None

    # Step 6: Success — update login time, return user data
    update_last_login(user["id"])

    user_data = {
        "id":       user["id"],
        "username": user["username"],
        "email":    user["email"],
    }
    return True, f"Welcome back, {user['username']}!", user_data


# ──────────────────────────────────────────────────────────────────────────────
#  SESSION TOKEN
# ──────────────────────────────────────────────────────────────────────────────

def generate_session_token() -> str:
    """
    Generates a cryptographically secure random session token.
    Uses secrets module (not random — random is NOT cryptographically secure).
    32 bytes = 256 bits of entropy — practically impossible to guess.
    """
    return secrets.token_hex(32)
