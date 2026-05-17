#!/usr/bin/env python3
"""
Models — User Data Management
In-memory user store with secure data handling.
Author: Sunny Bhardwaj
"""

import uuid
from datetime import datetime, timezone
from typing import Optional
from dataclasses import dataclass, field


@dataclass
class User:
    """Represents a registered user in the MFA system."""
    user_id: str
    username: str
    email: str
    password_hash: str
    totp_secret: Optional[str] = None
    mfa_enabled: bool = False
    is_active: bool = True
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_login: Optional[str] = None
    failed_login_count: int = 0

    def to_safe_dict(self) -> dict:
        """Return user data safe for API responses (no sensitive fields)."""
        return {
            "user_id": self.user_id,
            "username": self.username,
            "email": self.email,
            "mfa_enabled": self.mfa_enabled,
            "is_active": self.is_active,
            "created_at": self.created_at,
            "last_login": self.last_login
        }


class UserStore:
    """
    In-memory user store.
    In production, replace with PostgreSQL/MongoDB with encrypted fields.
    """

    def __init__(self):
        self._users: dict[str, User] = {}  # user_id -> User
        self._username_index: dict[str, str] = {}  # username -> user_id
        self._email_index: dict[str, str] = {}  # email -> user_id

    def create_user(self, username: str, email: str,
                    password_hash: str) -> User:
        """Create and store a new user."""
        if self.get_by_username(username):
            raise ValueError(f"Username '{username}' already exists")
        if self.get_by_email(email):
            raise ValueError(f"Email '{email}' already registered")

        user = User(
            user_id=str(uuid.uuid4()),
            username=username,
            email=email,
            password_hash=password_hash
        )

        self._users[user.user_id] = user
        self._username_index[username.lower()] = user.user_id
        self._email_index[email.lower()] = user.user_id

        return user

    def get_by_id(self, user_id: str) -> Optional[User]:
        return self._users.get(user_id)

    def get_by_username(self, username: str) -> Optional[User]:
        user_id = self._username_index.get(username.lower())
        return self._users.get(user_id) if user_id else None

    def get_by_email(self, email: str) -> Optional[User]:
        user_id = self._email_index.get(email.lower())
        return self._users.get(user_id) if user_id else None

    def update_mfa_secret(self, user_id: str, secret: str) -> bool:
        user = self._users.get(user_id)
        if not user:
            return False
        user.totp_secret = secret
        return True

    def enable_mfa(self, user_id: str) -> bool:
        user = self._users.get(user_id)
        if not user or not user.totp_secret:
            return False
        user.mfa_enabled = True
        return True

    def update_last_login(self, user_id: str):
        user = self._users.get(user_id)
        if user:
            user.last_login = datetime.now(timezone.utc).isoformat()
            user.failed_login_count = 0

    def count(self) -> int:
        return len(self._users)


# Singleton store instance
user_store = UserStore()
