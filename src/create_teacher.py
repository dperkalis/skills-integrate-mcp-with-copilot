import argparse
import getpass
import hashlib
import json
import os
import secrets
from pathlib import Path

PASSWORD_HASH_ITERATIONS = 310_000
TEACHERS_FILE = Path(
    os.environ.get("TEACHERS_FILE", Path(__file__).parent / "teachers.json"),
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Add a teacher account for the activities app",
    )
    parser.add_argument("username", help="Teacher username")
    username = parser.parse_args().username.strip()
    if not username:
        parser.error("username cannot be empty")

    password = getpass.getpass("Teacher password (12+ characters): ")
    if len(password) < 12:
        parser.error("password must be at least 12 characters")
    if password != getpass.getpass("Confirm password: "):
        parser.error("passwords do not match")

    if TEACHERS_FILE.exists():
        with TEACHERS_FILE.open(encoding="utf-8") as file:
            data = json.load(file)
    else:
        data = {"teachers": {}}

    teachers = data.get("teachers") if isinstance(data, dict) else None
    if not isinstance(teachers, dict):
        parser.error("teachers.json must contain a teachers object")
    if username in teachers:
        parser.error(f"teacher account {username!r} already exists")

    salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_HASH_ITERATIONS,
    )
    teachers[username] = {
        "salt": salt.hex(),
        "password_hash": password_hash.hex(),
    }

    TEACHERS_FILE.write_text(
        json.dumps(data, indent=2) + "\n",
        encoding="utf-8",
    )
    os.chmod(TEACHERS_FILE, 0o600)
    print(f"Added teacher account {username!r} to {TEACHERS_FILE}")


if __name__ == "__main__":
    main()
