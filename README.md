# Password Analysis Tool with Password Expiry Reminder and Automatic Email Notification

A responsive Flask web application for analyzing password strength, generating personalized recommendations, tracking user-specific analysis history, monitoring a 30-day password expiry cycle, and sending automatic Gmail SMTP email notifications when a password expires.

## Features

- **Home Page (`index.html`)**: Project introduction, purpose of password analysis, importance of strong passwords, feature overview, navigation bar, and Register/Login CTAs.
- **User Authentication**: Registration and login with Werkzeug password hashing, Flask session management, CSRF protection, and duplicate username/email prevention.
- **Personalized Dashboard**: Displays total, Weak, Medium, and Strong password counts, password expiry date, remaining days, email notification status, and quick actions.
- **Password Strength Analyzer**: Evaluates 5 rules (8+ chars, uppercase, lowercase, numbers, special characters), scores out of 5, shows a dynamic strength meter and recommendations, and **never stores or logs** the analyzed password.
- **Analysis Reports & History**: Dedicated report view and user-specific analysis history stored in `analysis_history.json`.
- **30-Day Password Expiry Reminder**:
  - Green banner when > 3 days remain.
  - Yellow/orange warning banner when ≤ 3 days remain.
  - Red expired banner with Update Password button when 30 days have passed.
- **Automatic Email Notification**: Background `APScheduler` job checks expired accounts periodically (plus checks on startup, login, and protected routes), sends one Gmail SMTP email per expiry cycle, records `email_notified` in `users.json`, and resets it when the user updates their password.

## Project Structure

```
password/
├── app.py
├── simulate_expiry.py
├── requirements.txt
├── .env.example
├── users.json
├── analysis_history.json
├── README.md
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── register.html
│   ├── login.html
│   ├── dashboard.html
│   ├── analyze.html
│   ├── report.html
│   ├── history.html
│   └── update_password.html
├── static/
│   ├── css/style.css
│   └── js/main.js
└── tests/
    └── test_app.py
```

## Installation

1. Open a terminal in the project folder:
   ```bash
   cd c:\Users\Dell\OneDrive\Desktop\password
   ```
2. Install dependencies:
   ```bash
   python -m pip install -r requirements.txt
   ```

## Gmail SMTP & Environment Configuration

1. Copy `.env.example` to `.env`:
   ```bash
   copy .env.example .env
   ```
2. Generate a **Gmail App Password**:
   - Sign in to your Google Account and go to **Security**.
   - Enable **2-Step Verification** if it is not already enabled.
   - Search for **App passwords**, select **Mail** / **Other (Custom name)** (e.g., `Password Analysis Tool`), and generate a 16-character App Password.
3. Update `.env` with your credentials (never hardcode them in Python files):
   ```env
   SECRET_KEY=your-random-secret-key
   SMTP_EMAIL=your-email@gmail.com
   SMTP_APP_PASSWORD=abcdefghijklmnop
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=587
   EXPIRY_CHECK_INTERVAL_MINUTES=5
   ```

> If `SMTP_EMAIL` or `SMTP_APP_PASSWORD` is not configured, the application logs a clear warning and continues running without crashing.

## Running the Application

```bash
python app.py
```

Then open your browser at `http://127.0.0.1:5000`.

## Testing Instructions

### 1. Run the Automated Test Suite
```bash
python -m unittest discover -s tests -v
```

### 2. Simulate 30-Day Expiry Without Waiting
Register a user (e.g. `alice`) in the web app, then run:

- **Simulate 3-day warning (2 days remaining):**
  ```bash
  python simulate_expiry.py alice --days-ago 28
  ```
- **Simulate expired password (31 days old) and trigger email check:**
  ```bash
  python simulate_expiry.py alice --days-ago 31 --check
  ```

Verify that:
- The dashboard displays the yellow warning or red expired banner.
- The registered email receives `"Password Expired – Password Analysis Tool"` (when SMTP is configured).
- `email_notified` becomes `true` in `users.json` and duplicate emails are prevented.
- Updating the password via `/update-password` resets the 30-day countdown and `email_notified` back to `false`.
