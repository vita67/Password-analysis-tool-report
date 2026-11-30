import os
import re
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import MagicMock, patch

from app import (
    PASSWORD_VALIDITY_DAYS,
    check_all_expired_users,
    create_app,
    evaluate_password,
    read_json,
    utc_now,
    write_json,
)


class PasswordToolTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.users_file = os.path.join(self.tmpdir.name, "users.json")
        self.history_file = os.path.join(self.tmpdir.name, "analysis_history.json")

        self.app = create_app(
            {
                "TESTING": True,
                "ENABLE_SCHEDULER": False,
                "USERS_FILE": self.users_file,
                "HISTORY_FILE": self.history_file,
                "SECRET_KEY": "test-secret-key",
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmpdir.cleanup()

    def _extract_csrf(self, html_bytes):
        html = html_bytes.decode("utf-8")
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(match, "CSRF token should be present in form")
        return match.group(1)

    def _register_user(self, username="alice", email="alice@example.com", password="Password@123"):
        resp = self.client.get("/register")
        token = self._extract_csrf(resp.data)
        return self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "username": username,
                "email": email,
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )

    def _login_user(self, username="alice", password="Password@123"):
        resp = self.client.get("/login")
        token = self._extract_csrf(resp.data)
        return self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "username": username,
                "password": password,
            },
            follow_redirects=True,
        )

    def test_home_page_renders(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Password Analysis Tool", resp.data)
        self.assertIn(b"Register", resp.data)
        self.assertIn(b"Login", resp.data)

    def test_unauthorized_access_blocked(self):
        for route in ["/dashboard", "/analyze", "/report", "/history", "/update-password"]:
            resp = self.client.get(route, follow_redirects=False)
            self.assertEqual(resp.status_code, 302, f"Route {route} should redirect when unauthenticated")
            self.assertIn("/login", resp.headers["Location"])

    def test_registration_and_duplicate_validation(self):
        resp = self._register_user("alice", "alice@example.com", "StrongPass!1")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Registration successful", resp.data)

        users = read_json(self.users_file)
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["username"], "alice")
        self.assertEqual(users[0]["email"], "alice@example.com")
        self.assertNotIn("StrongPass!1", str(users[0]))
        self.assertFalse(users[0]["email_notified"])

        # Duplicate username
        resp_dup_user = self._register_user("alice", "other@example.com", "StrongPass!1")
        self.assertEqual(resp_dup_user.status_code, 400)
        self.assertIn(b"username is already registered", resp_dup_user.data)

        # Duplicate email
        resp_dup_email = self._register_user("bob", "alice@example.com", "StrongPass!1")
        self.assertEqual(resp_dup_email.status_code, 400)
        self.assertIn(b"email address is already registered", resp_dup_email.data)

    def test_register_page_contains_live_strength_checker(self):
        resp = self.client.get("/register")
        self.assertEqual(resp.status_code, 200)
        for marker in [
            b'id="registerForm"',
            b'id="regStrengthLabel"',
            b'id="regScoreLabel"',
            b'id="regStrengthBar"',
            b'id="regRequirementsList"',
            b'id="regRecommendationsList"',
            b'id="regValidationAlert"',
            b'data-req="length"',
            b'data-req="uppercase"',
            b'data-req="lowercase"',
            b'data-req="numbers"',
            b'data-req="special"',
        ]:
            self.assertIn(marker, resp.data)

    def test_registration_rejects_weak_medium_and_mismatched_passwords(self):
        # Weak password (< 8 chars, missing uppercase/numbers/special)
        weak_resp = self._register_user("weakuser", "weak@example.com", "abc")
        self.assertEqual(weak_resp.status_code, 400)
        self.assertIn(b"Password must meet all 5 security requirements", weak_resp.data)

        # Medium password (missing special character)
        med_resp = self._register_user("meduser", "med@example.com", "Abcdefg1")
        self.assertEqual(med_resp.status_code, 400)
        self.assertIn(b"Password must meet all 5 security requirements", med_resp.data)
        self.assertIn(b"Special characters", med_resp.data)

        # Mismatched confirm password
        page = self.client.get("/register")
        token = self._extract_csrf(page.data)
        mismatch_resp = self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "username": "mismatch",
                "email": "mismatch@example.com",
                "password": "StrongPass!1",
                "confirm_password": "StrongPass!2",
            },
            follow_redirects=True,
        )
        self.assertEqual(mismatch_resp.status_code, 400)
        self.assertIn(b"do not match", mismatch_resp.data)

        # Confirm no users were created
        self.assertEqual(len(read_json(self.users_file)), 0)

    def test_login_logout_and_invalid_credentials(self):
        self._register_user("alice", "alice@example.com", "StrongPass!1")

        bad = self._login_user("alice", "WrongPassword")
        self.assertEqual(bad.status_code, 401)
        self.assertIn(b"Invalid username or password", bad.data)

        good = self._login_user("alice", "StrongPass!1")
        self.assertEqual(good.status_code, 200)
        self.assertIn(b"Welcome, alice!", good.data)

        out = self.client.get("/logout", follow_redirects=True)
        self.assertEqual(out.status_code, 200)
        self.assertIn(b"logged out", out.data)

    def test_password_evaluation_classifications(self):
        weak = evaluate_password("abc")
        self.assertEqual(weak["strength"], "Weak")
        self.assertEqual(weak["score"], 1)

        medium = evaluate_password("Abcdefg1")
        self.assertEqual(medium["strength"], "Medium")
        self.assertEqual(medium["score"], 4)

        strong = evaluate_password("Abcdefg1!")
        self.assertEqual(strong["strength"], "Strong")
        self.assertEqual(strong["score"], 5)

    def test_analyze_report_history_and_privacy(self):
        self._register_user("alice", "alice@example.com", "StrongPass!1")
        self._login_user("alice", "StrongPass!1")

        secret_pw = "MySuperSecret#99"
        resp = self.client.get("/analyze")
        token = self._extract_csrf(resp.data)
        post_resp = self.client.post(
            "/analyze",
            data={"csrf_token": token, "password": secret_pw},
            follow_redirects=True,
        )
        self.assertEqual(post_resp.status_code, 200)
        self.assertIn(b"Password Analysis Report", post_resp.data)
        self.assertIn(b"Strong", post_resp.data)
        self.assertIn(b"5 / 5", post_resp.data)
        self.assertNotIn(secret_pw.encode("utf-8"), post_resp.data)

        history = read_json(self.history_file)
        self.assertEqual(len(history), 1)
        self.assertNotIn(secret_pw, str(history))

        hist_resp = self.client.get("/history")
        self.assertEqual(hist_resp.status_code, 200)
        self.assertIn(b"5 / 5", hist_resp.data)

        # User isolation check
        analysis_id = history[0]["analysis_id"]
        self.client.get("/logout")
        self._register_user("bob", "bob@example.com", "StrongPass!2")
        self._login_user("bob", "StrongPass!2")
        bob_resp = self.client.get(f"/report/{analysis_id}", follow_redirects=True)
        self.assertIn(b"Analysis report not found", bob_resp.data)

    def test_expiry_warning_and_expired_states(self):
        self._register_user("alice", "alice@example.com", "StrongPass!1")
        self._login_user("alice", "StrongPass!1")

        # 28 days ago -> 2 days remaining -> Warning banner
        users = read_json(self.users_file)
        created_28 = utc_now() - timedelta(days=28)
        users[0]["password_created_at"] = created_28.isoformat()
        users[0]["password_expiry_date"] = (created_28 + timedelta(days=PASSWORD_VALIDITY_DAYS)).isoformat()
        write_json(self.users_file, users)

        dash_warn = self.client.get("/dashboard")
        self.assertIn(b"expiry-warning", dash_warn.data)
        self.assertIn(
            b"Your password will expire soon. Please update your password to keep your account secure.",
            dash_warn.data,
        )

        # 31 days ago -> Expired banner
        created_31 = utc_now() - timedelta(days=31)
        users[0]["password_created_at"] = created_31.isoformat()
        users[0]["password_expiry_date"] = (created_31 + timedelta(days=PASSWORD_VALIDITY_DAYS)).isoformat()
        write_json(self.users_file, users)

        dash_exp = self.client.get("/dashboard")
        self.assertIn(b"expiry-expired", dash_exp.data)
        self.assertIn(
            b"Your password has been used for one month. Please update your password to keep your account secure.",
            dash_exp.data,
        )

    @patch.dict(
        os.environ,
        {
            "SMTP_EMAIL": "sender@gmail.com",
            "SMTP_APP_PASSWORD": "test-app-password",
            "SMTP_HOST": "smtp.gmail.com",
            "SMTP_PORT": "587",
        },
    )
    @patch("app.smtplib.SMTP")
    def test_automatic_email_notification_and_reset(self, mock_smtp):
        mock_server = MagicMock()
        mock_smtp.return_value.__enter__.return_value = mock_server

        self._register_user("alice", "alice@example.com", "StrongPass!1")
        users = read_json(self.users_file)
        created_31 = utc_now() - timedelta(days=31)
        users[0]["password_created_at"] = created_31.isoformat()
        users[0]["password_expiry_date"] = (created_31 + timedelta(days=PASSWORD_VALIDITY_DAYS)).isoformat()
        write_json(self.users_file, users)

        # First check sends 1 email
        check_all_expired_users(self.users_file)
        self.assertEqual(mock_server.send_message.call_count, 1)
        sent_msg = mock_server.send_message.call_args[0][0]
        self.assertEqual(sent_msg["Subject"], "Password Expired – Password Analysis Tool")
        self.assertEqual(sent_msg["To"], "alice@example.com")
        self.assertIn("30-day validity period", sent_msg.get_content())

        users = read_json(self.users_file)
        self.assertTrue(users[0]["email_notified"])

        # Second check prevents duplicate email
        check_all_expired_users(self.users_file)
        self.assertEqual(mock_server.send_message.call_count, 1)

        # Update password resets expiry and email_notified
        self._login_user("alice", "StrongPass!1")
        up_get = self.client.get("/update-password")
        token = self._extract_csrf(up_get.data)
        up_post = self.client.post(
            "/update-password",
            data={
                "csrf_token": token,
                "current_password": "StrongPass!1",
                "new_password": "NewStrongPass!2",
                "confirm_password": "NewStrongPass!2",
            },
            follow_redirects=True,
        )
        self.assertEqual(up_post.status_code, 200)
        self.assertIn(b"Password updated successfully", up_post.data)
        self.assertIn(b"expiry-normal", up_post.data)

        users = read_json(self.users_file)
        self.assertFalse(users[0]["email_notified"])
        self.assertIsNone(users[0]["email_notified_at"])

    @patch.dict(os.environ, {"SMTP_EMAIL": "", "SMTP_APP_PASSWORD": ""})
    def test_missing_smtp_does_not_crash(self):
        self._register_user("alice", "alice@example.com", "StrongPass!1")
        users = read_json(self.users_file)
        created_31 = utc_now() - timedelta(days=31)
        users[0]["password_created_at"] = created_31.isoformat()
        users[0]["password_expiry_date"] = (created_31 + timedelta(days=PASSWORD_VALIDITY_DAYS)).isoformat()
        write_json(self.users_file, users)

        check_all_expired_users(self.users_file)
        users = read_json(self.users_file)
        self.assertFalse(users[0]["email_notified"])


if __name__ == "__main__":
    unittest.main()
