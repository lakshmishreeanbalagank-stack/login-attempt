"""Simulated brute-force attacks against AuthController."""
import logging
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from auth_control import AuthController

GOOD = "Correct-Horse-9!"


class Clock:
    """Simulated time, so a 15-minute lockout can be tested instantly."""
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


clock = Clock()


class SimTime(logging.Filter):
    def filter(self, record):
        record.sim = time.strftime("%H:%M:%S", time.gmtime(clock.t))
        return True


handler = logging.StreamHandler(sys.stdout)
handler.addFilter(SimTime())
handler.setFormatter(logging.Formatter("%(sim)s %(levelname)-7s %(message)s"))
logging.basicConfig(level=logging.INFO, handlers=[handler])

passed = failed = 0


def check(name, condition):
    global passed, failed
    passed += bool(condition)
    failed += not condition
    print(f"  [{'PASS' if condition else 'FAIL'}] {name}")


def new_system():
    auth = AuthController(clock=clock)
    auth.register("alice", GOOD)
    return auth


def attack(auth, user, ip, password="wrong"):
    r = auth.login(user, password, ip)
    print(f"           -> {r.status} (retry_after={r.retry_after}s)")
    return r


print("\n=== TEST 1: brute-force loop on one account ===")
auth = new_system()
results = []
for i in range(1, 6):
    r = attack(auth, "alice", "203.0.113.5", f"guess{i}")
    results.append(r.status)
    clock.t += r.retry_after if r.status == "INVALID" else 0
check("first 4 failures rejected as INVALID", results[:4] == ["INVALID"] * 4)
check("5th failure locks the account", results[4] == "LOCKED")
r = attack(auth, "alice", "203.0.113.5", GOOD)
check("correct password refused while locked", r.status == "LOCKED")
r = attack(auth, "ALICE ", "198.51.100.7", GOOD)
check("new IP and changed case do not bypass lock", r.status == "LOCKED")

print("\n=== TEST 2: lockout lasts 15 minutes ===")
clock.t += 899
check("still locked at 14m59s",
      attack(auth, "alice", "198.51.100.7", GOOD).status == "LOCKED")
clock.t += 1
check("login works at 15m00s",
      attack(auth, "alice", "198.51.100.7", GOOD).status == "SUCCESS")

print("\n=== TEST 3: progressive delay ===")
auth = new_system()
attack(auth, "alice", "192.0.2.10")
r = attack(auth, "alice", "192.0.2.10")
check("instant retry is throttled", r.status == "THROTTLED")
delays = []
clock.t += 1
for _ in range(3):
    r = attack(auth, "alice", "192.0.2.10")
    delays.append(r.retry_after)
    clock.t += r.retry_after
check("delay doubles: 2s, 4s, 8s", delays == [2, 4, 8])

print("\n=== TEST 4: success resets the account counter ===")
check("correct password after delay succeeds",
      attack(auth, "alice", "192.0.2.10", GOOD).status == "SUCCESS")
check("next failure counts as the 1st again",
      attack(auth, "alice", "192.0.2.10").retry_after == 1)

print("\n=== TEST 5: password spraying from one IP ===")
auth = new_system()
logging.getLogger().setLevel(logging.WARNING)  # keep the loop output short
statuses = [auth.login(f"user{i}", "Password123", "203.0.113.99").status
            for i in range(25)]
logging.getLogger().setLevel(logging.INFO)
print(f"           25 attempts: INVALID={statuses.count('INVALID')} "
      f"LOCKED={statuses.count('LOCKED')}")
check("IP locked on the 20th failure", statuses.index("LOCKED") == 19)
check("locked IP cannot reach a real account",
      attack(auth, "alice", "203.0.113.99", GOOD).status == "LOCKED")

print("\n=== TEST 6: 50 parallel guesses ===")
auth = new_system()
logging.getLogger().setLevel(logging.CRITICAL)
with ThreadPoolExecutor(max_workers=20) as pool:
    statuses = list(pool.map(
        lambda i: auth.login("alice", f"g{i}", "203.0.113.50").status,
        range(50)))
logging.getLogger().setLevel(logging.INFO)
counted = auth.db.execute(
    "SELECT COUNT(*) FROM audit_log WHERE event='LOGIN_FAIL'").fetchone()[0]
print(f"           passwords actually checked: {counted} of 50")
check("parallel requests cannot slip past the delay", counted == 1)

print(f"\nRESULT: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
