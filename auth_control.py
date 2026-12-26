"""Login attempt control: rate limiting, failure counters, temporary lockout."""
import hashlib
import hmac
import logging
import os
import sqlite3
import threading
import time
from dataclasses import dataclass

MAX_USER_FAILURES = 5        # consecutive failures before an account locks
MAX_IP_FAILURES = 20         # failures before an IP locks (higher: shared networks)
LOCKOUT_SECONDS = 15 * 60
IP_WINDOW_SECONDS = 15 * 60  # IP counter expires after this much quiet time
DELAYS = {1: 1, 2: 2, 3: 4, 4: 8}  # progressive delay (s) after nth failure
ITERATIONS = 600_000         # PBKDF2-HMAC-SHA256 work factor

audit = logging.getLogger("security.audit")


@dataclass
class Result:
    status: str             # SUCCESS | INVALID | THROTTLED | LOCKED
    retry_after: int = 0    # seconds the client must wait


def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)


class AuthController:
    def __init__(self, db_path=":memory:", clock=time.time):
        self.clock = clock  # injectable, so tests can fast-forward time
        self.lock = threading.Lock()  # stops parallel guesses racing the counter
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS users(
                username TEXT PRIMARY KEY, salt BLOB, pw_hash BLOB);
            CREATE TABLE IF NOT EXISTS attempts(
                key TEXT PRIMARY KEY, failures INTEGER,
                last_failure REAL, locked_until REAL);
            CREATE TABLE IF NOT EXISTS audit_log(
                ts REAL, event TEXT, username TEXT, ip TEXT, detail TEXT);
        """)
        self._dummy_salt = os.urandom(16)

    def register(self, username: str, password: str) -> None:
        salt = os.urandom(16)
        with self.lock, self.db:
            self.db.execute("INSERT INTO users VALUES(?,?,?)",
                            (self._norm(username), salt, _hash(password, salt)))

    def login(self, username: str, password: str, ip: str) -> Result:
        user = self._norm(username)
        with self.lock, self.db:
            now = self.clock()
            u_key, ip_key = f"user:{user}", f"ip:{ip}"
            u_fail, u_last, u_until = self._load(u_key, now)
            ip_fail, _, ip_until = self._load(ip_key, now)

            # 1. Locked? Reject before checking the password.
            until = max(u_until, ip_until)
            if until > now:
                self._audit("BLOCKED", user, ip, "attempt during lockout")
                return Result("LOCKED", int(until - now))

            # 2. Progressive delay. Early retries are refused, not counted.
            wait = u_last + DELAYS.get(u_fail, 0) - now
            if wait > 0:
                self._audit("THROTTLED", user, ip, f"retried {wait:.0f}s early")
                return Result("THROTTLED", int(wait + 0.999))

            # 3. Verify password.
            if self._verify(user, password):
                # Reset the account only. Clearing the IP counter would let an
                # attacker reset it by logging in to their own account.
                self.db.execute("DELETE FROM attempts WHERE key=?", (u_key,))
                self._audit("LOGIN_OK", user, ip, "counter reset")
                return Result("SUCCESS")

            # 4. Record the failure against both username and IP.
            self._audit("LOGIN_FAIL", user, ip,
                        f"user={u_fail + 1}/{MAX_USER_FAILURES} "
                        f"ip={ip_fail + 1}/{MAX_IP_FAILURES}")
            locked = False
            for key, count, limit, event in (
                    (u_key, u_fail + 1, MAX_USER_FAILURES, "ACCOUNT_LOCKED"),
                    (ip_key, ip_fail + 1, MAX_IP_FAILURES, "IP_LOCKED")):
                lock_until = now + LOCKOUT_SECONDS if count >= limit else 0
                self.db.execute("REPLACE INTO attempts VALUES(?,?,?,?)",
                                (key, count, now, lock_until))
                if lock_until:
                    locked = True
                    self._audit(event, user, ip,
                                f"{count} failures, locked {LOCKOUT_SECONDS}s")
            if locked:
                return Result("LOCKED", LOCKOUT_SECONDS)
            return Result("INVALID", DELAYS.get(u_fail + 1, 0))

    @staticmethod
    def _norm(username: str) -> str:
        return username.strip().lower()

    def _load(self, key, now):
        row = self.db.execute(
            "SELECT failures, last_failure, locked_until FROM attempts "
            "WHERE key=?", (key,)).fetchone()
        if row is None:
            return 0, 0.0, 0.0
        _, last, until = row
        expired = until and until <= now
        stale = key.startswith("ip:") and not until and \
            now - last > IP_WINDOW_SECONDS
        if expired or stale:
            self.db.execute("DELETE FROM attempts WHERE key=?", (key,))
            if expired:
                audit.info("LOCK_EXPIRED key=%r", key)
            return 0, 0.0, 0.0
        return row

    def _verify(self, user, password) -> bool:
        row = self.db.execute(
            "SELECT salt, pw_hash FROM users WHERE username=?", (user,)).fetchone()
        # Unknown users cost the same hashing time and get the same response.
        salt, expected = row if row else (self._dummy_salt, b"")
        return hmac.compare_digest(_hash(password, salt), expected)

    def _audit(self, event, user, ip, detail):
        self.db.execute("INSERT INTO audit_log VALUES(?,?,?,?,?)",
                        (self.clock(), event, user, ip, detail))
        level = logging.WARNING if "LOCKED" in event else logging.INFO
        # %r escapes newlines, which blocks forged log lines
        audit.log(level, "%s user=%r ip=%r %s", event, user, ip, detail)
