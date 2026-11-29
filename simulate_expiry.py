"""Helper script to simulate password warning (<= 3 days) or 30-day expiry for testing."""
import argparse
from datetime import timedelta

from app import (
    PASSWORD_VALIDITY_DAYS,
    USERS_FILE,
    check_all_expired_users,
    read_json,
    utc_now,
    write_json,
)


def simulate(username: str, days_ago: int, trigger_check: bool) -> None:
    users = read_json(USERS_FILE)
    target = next((u for u in users if u["username"].lower() == username.lower()), None)
    if not target:
        print(f"User '{username}' not found in {USERS_FILE}.")
        return

    created_at = utc_now() - timedelta(days=days_ago)
    expiry_date = created_at + timedelta(days=PASSWORD_VALIDITY_DAYS)

    target["password_created_at"] = created_at.isoformat()
    target["password_expiry_date"] = expiry_date.isoformat()
    target["email_notified"] = False
    target["email_notified_at"] = None

    write_json(USERS_FILE, users)
    print(
        f"Updated '{target['username']}': password_created_at set to {days_ago} day(s) ago "
        f"(expiry: {expiry_date.isoformat()})."
    )

    if trigger_check:
        print("Running expiry check now...")
        check_all_expired_users(USERS_FILE)
        updated = next(u for u in read_json(USERS_FILE) if u["user_id"] == target["user_id"])
        print(f"email_notified = {updated['email_notified']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simulate password age for expiry testing.")
    parser.add_argument("username", help="Username to update in users.json")
    parser.add_argument(
        "--days-ago",
        type=int,
        default=31,
        help="How many days ago the password was created (28 = 2 days left warning, 31 = expired)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Immediately run background expiry check & email notification",
    )
    args = parser.parse_args()
    simulate(args.username, args.days_ago, args.check)
