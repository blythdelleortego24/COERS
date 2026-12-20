# CAIS-OERS

Enrollment and registration for Capul Agro-Industrial School. This implementation preserves the supplied CAIS-OERS HTML design and implements the workflow in the supplied Chapters 1–3 document using Express and MySQL/MariaDB.

## Start in Visual Studio Code

Prerequisites: Node.js 22 or newer, npm, and a running MySQL 8 or MariaDB 10.11 database. Extract the ZIP, open the `CAIS-OERS` folder in VS Code, then open its terminal.

1. Create the database and a dedicated database user. Use your database administration tool or the statements below. Replace the example password; do not use the MySQL root account for the app.

```sql
CREATE DATABASE coers CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'coers'@'localhost' IDENTIFIED BY 'replace-with-a-unique-strong-password';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES ON coers.* TO 'coers'@'localhost';
```

2. Copy `.env.example` to `.env` (Windows PowerShell: `Copy-Item .env.example .env`; Linux/macOS: `cp .env.example .env`). Fill in the database details.
3. Generate the document encryption key and paste its result into `FILE_ENCRYPTION_KEY` in `.env`:

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
npm ci
npm run db:migrate
npm run admin:create
npm start
```

To enable student password-reset emails, configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASSWORD`, and `MAIL_FROM` in `.env` using credentials from the school's approved email provider. Use the provider's TLS-enabled SMTP submission service (typically port 587 with STARTTLS or port 465 with implicit TLS), and an authenticated sender address. Do not commit SMTP credentials. Apply schema changes with `npm run db:migrate` and restart the app after configuring mail. Test delivery and recovery using a disposable student account before production.

The administrator setup prompts for a work email, name and a hidden password. Password input displays masking stars (not the password itself); type the password and press Enter, then type it again to confirm. Use the VS Code integrated terminal (Terminal > New Terminal), not an output panel or non-interactive task. Passwords must be 12–128 characters. There are no default administrator credentials. Open `http://localhost:3000` (or `http://127.0.0.1:3000` in development); both local addresses are accepted on the configured scheme and port. Start commands can be run from another working directory; configuration and the default upload folder resolve from this project, while environment variables supplied by the host take precedence. Startup checks that MySQL and the migrated schema are reachable and exits with an explicit diagnostic if not.

Student and personnel accounts, enrollment data, and sessions are stored in MySQL/MariaDB InnoDB tables, not in the Node process. Registration and login both use the same project `.env` database settings. Sessions survive an app restart while their MySQL row and browser cookie remain valid; they expire after eight hours. If login fails, confirm the account is active and use the matching Student or Personnel portal. With a correct password, the app identifies a portal mismatch; it does not disclose account status when the password is wrong.

After signing in at `http://localhost:3000/admin/login`, configure the school year and sections. Enrollment starts **closed**; open it under **School Years**. Reference grade levels, tracks, strands and document requirements are seeded from the UI. Check that these match the school's actual offerings before opening enrollment. Student entry: `/student/login`; personnel entry: `/admin/login`; `/staff/login` is an alias to the same authorized personnel console. As in the supplied UI, registrar and authorized personnel share an administrative role.

## What works

- Registration with email or LRN login; isolated learner records and server-enforced personnel permissions.
- Four-step BEEF-style enrollment form, drafts, review, declaration and submission.
- Private PDF/JPEG/PNG documents, maximum 5 MB, encrypted using AES-256-GCM. Verified one-time requirements carry into subsequent years; annual requirements are requested again.
- Search and filters; review, document verification, revision requests, rejection and approval.
- Manual section assignment by matching school year, grade and strand. Capacity overrides require confirmation and are audited. No automatic scheduling or section allocation.
- Secure random QR tokens. Scanning displays section, grade, school year, adviser, room and session without exposing learner name or LRN.
- Dashboard statistics, notifications, history, and audit logs. Open pages receive server-sent update events and refresh their authorized data immediately. A seven-second poll provides a fallback after connection interruptions.
- CSV, real XLSX, paginated PDF and LIS-preparation CSV exports. CSV formula values are neutralized. The preview shows 25 rows; exported reports contain all matching rows.
- Campus event creation, editing, publishing, unpublishing, viewing and deletion; announcements; personnel management; school-year management; landing and dashboard background images.
- Temporary personnel passwords require a change before mutations. Every signed-in user can change their password. Students can request a single-use, 30-minute password-reset link to their registered email. Configure SMTP in `.env` to enable delivery; without SMTP, the screen directs users to the registrar. Requests are rate-limited and do not reveal whether an account exists; successful resets revoke all active sessions.

## Deployment with an existing MySQL server

Use a persistent server that supports Node and MySQL connections. Set `NODE_ENV=production`, `APP_ORIGIN` to the exact public HTTPS origin (scheme, hostname and optional port only), the database credentials, a persistent `UPLOAD_DIR`, and `FILE_ENCRYPTION_KEY`. Set `TRUST_PROXY=1` only behind exactly one trusted reverse proxy. Keep MySQL private. On startup the app checks database connectivity and the migrated core schema before it begins listening.

Install dependencies with `npm ci --omit=dev`, run migrations once, create the initial administrator, then run `npm start` under a process manager such as systemd or your host's service manager. Proxy HTTPS traffic to Node using the example in `docs/nginx.conf.example`. Production cookies require HTTPS. `/health` checks database availability.

The database account needs schema privileges for migration; a separate migration account can run setup and the runtime account can then have only SELECT/INSERT/UPDATE/DELETE. Keep the encryption key outside the source repository and back it up securely. Losing it makes existing documents unreadable. Back up the MySQL database, the upload directory, and the encryption key together. Restore them into a separate environment and verify document downloads before relying on a backup.

Do not expose `storage/` as a static web directory. Only Express should serve authorized decrypted document downloads. The app uses same-origin cookies and CSRF tokens; `APP_ORIGIN` must match the browser URL exactly, including development ports.

## Database and private data

`database/001_initial.sql` contains schema definitions only; it is applied by `npm run db:migrate`. The migration creates reference data, not student accounts or enrollment records. Demo records are handled separately by the guarded `scripts/sample-data.js` utility and must only be used with a disposable test/demo database. Never commit `.env`, database dumps, local SQLite/database files, backups, logs, or files from private upload/storage directories. `.env.example` contains blank credential and key fields; supply unique values locally or through the deployment platform's secret manager.

The optional backup task writes authenticated encrypted backups under `BACKUP_DIR` (default `./backups`), a Git-ignored path. Use a separate, access-controlled backup destination for production, retain the database and document-encryption keys securely, and test restores only against a disposable database. Do not copy plaintext SQL dumps or learner documents into the repository.

## Docker option

A Dockerfile and Compose file are included. Docker was unavailable for execution in this workspace; the Compose deployment has not been run here.

Set `.env` as above and add a separate `MYSQL_ROOT_PASSWORD` for database initialization. Keep `DB_USER=coers`, not root. Then:

```sh
docker compose up -d db
docker compose run --rm app npm run db:migrate
docker compose run --rm app npm run admin:create
docker compose up -d app
```

For local testing use development mode and `APP_ORIGIN=http://localhost:3000`. For public use configure HTTPS, production mode, and the proxy. The database and upload directory use persistent named volumes. Never use `docker compose down -v` on live records.

## Tests

```sh
npm test
```

This runs the security and UI contract tests. The integration suite skips unless explicitly enabled. To test the full workflow, create an empty disposable database whose name contains `test`; point the DB variables and a disposable `UPLOAD_DIR` at it, then set `RUN_DB_TESTS=1` and run `npm test`. Windows PowerShell: `$env:RUN_DB_TESTS='1'`; Linux/macOS: `RUN_DB_TESTS=1 npm test`. Do not point tests at the live school database.

`database/001_initial.sql` is the readable initial schema. `npm run db:migrate` applies that schema idempotently and adds reference data, without demo accounts or enrolled learners. Demonstration content is separate: `scripts/sample-data.js` requires a database containing `demo` or `test` plus `ALLOW_SAMPLE_DATA=YES`; it is blocked in production. Integration fixtures create synthetic learners only in the test database.

## Scope and operational limits

Read `docs/VERIFICATION.md`, `docs/REQUIREMENTS.md`, and `docs/TROUBLESHOOTING-REPORT.md` before public deployment. The troubleshooting report records the local authentication/database findings, tests performed, and limits of verification. This is a packaged implementation, not an already hosted public website. School-specific deployment, an official LIS import template, and real-device/production acceptance checks remain necessary. The LIS file is for preparation and manual mapping; no DepEd LIS API connection or certified direct-import compatibility is claimed.

The UI's bundled component runtime and local React assets are retained to preserve its design. The runtime evaluates its own trusted templates, so its Content Security Policy needs inline scripts/styles and script evaluation. It never evaluates user-supplied code. A future replacement of this runtime would allow a stricter CSP but would require separate visual regression work.

Transactions currently use a global database lock and load the relational working set to enforce consistent workflows and capacity decisions. This suits a small school installation; large-scale concurrency and load have not been benchmarked. Move to targeted repository queries and row-level workflow locks before scaling to large multi-school use.

Notifications are in-system only. SMS, grading, attendance, learning management, payments, automatic scheduling and automatic section assignment are outside this implementation. School personnel review the actual contents of uploaded documents; file validation is not automated credential authenticity verification.

