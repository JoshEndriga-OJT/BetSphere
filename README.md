# BetSphere

A local BetSphere betting platform MVP with three account types: bettors, tournament organizers, and administrators.

## Stack

- HTML5
- CSS3 with responsive breakpoints
- Python standard-library HTTP API and SQLite for the runnable local MVP
- Vanilla JavaScript frontend (no build step or dependencies)

## Run the working local system

The frontend must be served by the Python application so account and admin APIs work:

```bash
python server.py
```

Open `http://127.0.0.1:8080/`. The account portal is at `/portal.html`.

The application creates `betsphere.sqlite3` on first launch. No tournaments, bets, transactions, or audit activity are seeded. Three clearly labeled local test accounts are created for easier verification.

Create a different administrator interactively:

```bash
python create_admin.py
```

## Included

- Responsive BetSphere games and sports betting shell
- Bettor registration, login, logout, wallet, deposits, withdrawals, bet history, transactions, limits, and empty states
- Organizer registration, tournament creation, submission status, and organizer-owned tournament list
- Administrator setup, account suspension/reactivation, tournament approval/rejection/suspension/archive, settlement, and audit logs
- Server-side role checks for every protected operation
- Clean public tournament list backed by approved database records only
- Responsive portal and mobile-friendly authenticated layout

## Completion status

The local MVP is functional. Deposits and withdrawals are development-mode ledger operations, not real payment processing. Production still requires PostgreSQL/Redis, approved payment/KYC/geolocation integrations, refresh-token rotation, CSRF/rate limiting, email verification, password reset, MFA, secure file storage, live odds, notifications, monitoring, accessibility QA, security testing, legal review, and licenses.

## Local test accounts

- Bettor: `user` / `pass123`
- Organizer: `org` / `pass123`
- Administrator: `admin` / `pass123`

These accounts are for local testing only and are not suitable for deployment.

## Tests

```bash
python -m unittest -v test_server.py
```

## Vercel deployment

This repository includes a Vercel Python function entrypoint in `server.py` and
routes all public paths through it with `vercel.json`.

```bash
npx --yes vercel deploy . --prod
```

The Vercel runtime uses `/tmp/betsphere.sqlite3`. That storage is ephemeral and
per-instance, so the deployment is suitable for a hosted demo only. A durable
public deployment still needs a hosted PostgreSQL database and a shared session
store.
