import hashlib
import json
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException, Response

from src import app as activities_app


class AdminModeTests(unittest.TestCase):
    def setUp(self):
        self.activity_name = "Admin Mode Test Activity"
        activities_app.activities[self.activity_name] = {
            "description": "Test activity",
            "schedule": "Mondays",
            "max_participants": 3,
            "participants": [],
        }
        activities_app.teacher_sessions.clear()

    def tearDown(self):
        activities_app.activities.pop(self.activity_name, None)
        activities_app.teacher_sessions.clear()

    def test_public_activity_list_does_not_require_teacher_login(self):
        result = activities_app.get_activities()

        self.assertIn(self.activity_name, result)

    def test_signup_and_unregister_require_teacher_login(self):
        request = SimpleNamespace(cookies={})

        with self.assertRaises(HTTPException) as signup_error:
            activities_app.signup_for_activity(
                self.activity_name,
                "student@mergington.edu",
                request,
            )
        self.assertEqual(signup_error.exception.status_code, 401)

        with self.assertRaises(HTTPException) as unregister_error:
            activities_app.unregister_from_activity(
                self.activity_name,
                "student@mergington.edu",
                request,
            )
        self.assertEqual(unregister_error.exception.status_code, 401)
        self.assertEqual(
            activities_app.activities[self.activity_name]["participants"],
            [],
        )

    def test_teacher_login_sets_session_and_enables_management(self):
        password = "correct horse battery"
        salt = b"test-salt"
        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            activities_app.PASSWORD_HASH_ITERATIONS,
        )
        account_data = {
            "teachers": {
                "coach": {
                    "salt": salt.hex(),
                    "password_hash": password_hash.hex(),
                },
            },
        }

        with TemporaryDirectory() as directory:
            teachers_file = Path(directory) / "teachers.json"
            teachers_file.write_text(json.dumps(account_data), encoding="utf-8")
            with patch.object(activities_app, "TEACHERS_FILE", teachers_file):
                response = Response()
                activities_app.teacher_login(
                    activities_app.TeacherLogin(
                        username="coach",
                        password=password,
                    ),
                    response,
                )

        set_cookie = response.headers["set-cookie"]
        self.assertIn("httponly", set_cookie.lower())
        self.assertIn("samesite=strict", set_cookie.lower())
        token = set_cookie.split(";", maxsplit=1)[0].split("=", maxsplit=1)[1]
        request = SimpleNamespace(
            cookies={activities_app.SESSION_COOKIE: token},
        )
        self.assertTrue(activities_app.get_auth_status(request)["authenticated"])

        activities_app.signup_for_activity(
            self.activity_name,
            "student@mergington.edu",
            request,
        )
        self.assertIn(
            "student@mergington.edu",
            activities_app.activities[self.activity_name]["participants"],
        )
        activities_app.unregister_from_activity(
            self.activity_name,
            "student@mergington.edu",
            request,
        )
        self.assertEqual(
            activities_app.activities[self.activity_name]["participants"],
            [],
        )

    def test_invalid_teacher_credentials_are_rejected(self):
        with TemporaryDirectory() as directory:
            teachers_file = Path(directory) / "teachers.json"
            teachers_file.write_text(
                json.dumps({"teachers": {}}),
                encoding="utf-8",
            )
            with patch.object(activities_app, "TEACHERS_FILE", teachers_file):
                with self.assertRaises(HTTPException) as error:
                    activities_app.teacher_login(
                        activities_app.TeacherLogin(
                            username="unknown",
                            password="not a password",
                        ),
                        Response(),
                    )

        self.assertEqual(error.exception.status_code, 401)

    def test_expired_teacher_session_is_rejected(self):
        token = "expired-test-token"
        activities_app.teacher_sessions[token] = ("coach", time.time() - 1)
        request = SimpleNamespace(
            cookies={activities_app.SESSION_COOKIE: token},
        )

        with self.assertRaises(HTTPException) as error:
            activities_app.require_teacher(request)

        self.assertEqual(error.exception.status_code, 401)
        self.assertNotIn(token, activities_app.teacher_sessions)


if __name__ == "__main__":
    unittest.main()
