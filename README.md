# DriftGuard — Automated TLS Certificate & Header Posture Tracker

A local-first, three-tier web application for monitoring TLS certificate health and HTTP security-header posture across public websites.

## Features
- JWT authentication; first registered account receives the administrator role.
- Register and manage public HTTP/HTTPS assets.
- TLS certificate trust, validity window, expiry, negotiated protocol and cipher inspection.
- HTTP security-header checks for HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy and Permissions-Policy.
- Posture score, grade, scan history, persistent findings and critical/high alerts.
- Search, filtering, profile update API, alert resolution and optional scheduled scans.
- MySQL/MariaDB schema and tables created by a repeatable initialization command.

## Requirements
- Linux (tested instructions target Arch Linux), Node.js 20 or newer, npm, MySQL 8+ or MariaDB 10.6+.
- VS Code optional.

## Quick start
1. Install Node.js/npm and MySQL or MariaDB.
2. Start the database service.
3. `cd backend && cp .env.example .env`
4. Edit **backend/.env**. Set DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME and a random JWT_SECRET (32+ characters).
5. `cd backend && npm install && npm run db:init && npm run dev`
6. In another terminal: `cd frontend && cp .env.example .env && npm install && npm run dev`
7. Open http://localhost:5173 and register. The first registered account is admin.

Detailed steps are in `documentation/LOCAL_SETUP_AND_EXECUTION_GUIDE.pdf`.

## API summary
- `GET /api/health`
- `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`, `PATCH /api/auth/profile`
- `GET/POST /api/domains`, `PATCH/DELETE /api/domains/:id`
- `POST /api/domains/:id/scan`, `GET /api/domains/:id/scans`, `GET /api/domains/scans/:scanId`
- `GET /api/dashboard`
- `GET /api/alerts`, `PATCH /api/alerts/:id/resolve`

Authenticated routes require `Authorization: Bearer <JWT>`.

## Security and scope notes
- Scan only systems you own or are explicitly authorized to assess.
- The application blocks localhost/private/reserved address targets and revalidates redirect destinations. DNS is checked before probing, but this local educational scanner is not a hardened internet-facing scanning service; DNS rebinding and complex proxy/network edge cases require additional network-level controls for production.
- Certificate verification is recorded as a finding rather than suppressing inspection, so expired/untrusted certificates can still be reported.
- The score is a transparent heuristic for prioritization, not a compliance certification or vulnerability guarantee.
- Optional scheduler is disabled by default. Set `ENABLE_SCHEDULER=true` in backend/.env to scan active targets periodically.
- Do not expose the development server directly to the public internet. No AWS deployment is included in this phase.

## Project layout
- `frontend/` React/Vite application
- `backend/` Express API, scanner and database initialization
- `database/` schema/seed reference files
- `documentation/` local setup PDF

## Database initialization privilege note
The DB account needs a temporary global `CREATE` privilege to create the database on first initialization. After creating the user and granting `driftguard.*` privileges, run `GRANT CREATE ON *.* TO 'driftguard_user'@'localhost';`, execute `npm run db:init`, then revoke it with `REVOKE CREATE ON *.* FROM 'driftguard_user'@'localhost';`. The PDF guide includes the exact commands.
