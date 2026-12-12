# University Records System: Secure Access Control

A small web-based University Records System (users, student profiles, courses,
enrollments, grades and a security audit log) secured with role-based and
record-level access control.

**Stack:** Node.js 20+, Express 5, Nunjucks (auto-escaping), PostgreSQL 14+,
Argon2id password hashing. Tests: Mocha + Supertest.

## 1. Repository layout

```
README.md
package.json            npm scripts and dependencies (run every command from here)
.env.example            template for the single .env file (git-ignored)
source/src/
  server.js             HTTP server entry point
  app.js                Express app: security headers, sessions, CSRF, error pages
  lib/                  db (parameterized queries), security (auth/sessions),
                        authz (RBAC + record checks), validation, audit (hash-chained log)
  routes/               auth, main, records, auditor, admin
  views/ public/        Nunjucks templates and stylesheet
database/
  setup_db.sh           creates roles + database, loads schema, seed data and grants
  schema.sql            tables, constraints, append-only audit_log triggers
  seed-data.sql         demo data for all five roles (Argon2id hashes only)
  grants.sql            least-privilege grants for the application account
  generate_seed.js      regenerates seed-data.sql
tests/                  35 automated security tests (T01–T35) + evidence capture
evidence/               generated test results and screenshots
docs/                   threat-model review and record-level constraint notes
```

## 2. Prerequisites

- Node.js 20 or newer and npm
- PostgreSQL 14 or newer, running locally, with `psql` on the PATH
- A PostgreSQL superuser (default `postgres`) that `psql -h 127.0.0.1 -U postgres`
  can log in as (via `~/.pgpass`, `PGPASSWORD` or `trust` auth). It is used **only**
  by `setup_db.sh` to create the roles and databases.
- Optional: Chromium or Google Chrome, for `npm run evidence` screenshots

## 3. Setup

```bash
# 1. Install dependencies (from the repository root)
npm install

# 2. Create the configuration file and set real passwords / secret
cp .env.example .env
#    edit .env: DB_OWNER_PASSWORD, DB_APP_PASSWORD, SECRET_KEY
#    SECRET_KEY: node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"

# 3. Create the database (roles uni_owner / uni_app, schema, seed data, grants)
npm run setup-db

# 4. Start the application
npm start
#    -> Server running on http://localhost:5000   (PORT in .env)
```

`npm run setup-db` drops and recreates the database, so it can also be used to
reset all data (for example before recording the demo).

`.env` is listed in `.gitignore`; only `.env.example` with placeholder values is
committed. The running application connects as `uni_app`, which has only the
table/column privileges listed in `database/grants.sql` (no DROP, ALTER, or
DELETE on students/grades; INSERT/SELECT only on `audit_log`).

## 4. Demo accounts

| Username | Password | Role / note |
|---|---|---|
| `admin` | `Admin#Demo2026` | System Administrator |
| `auditor` | `Auditor#Demo2026` | Security Auditor |
| `registrar` | `Registrar#Demo2026` | Registrar |
| `lec.nguyen` | `Lecturer#Demo2026` | Lecturer, assigned to IS301 and SE202 |
| `lec.tran` | `Lecturer#Demo2026` | Lecturer, assigned to DB201 |
| `sv001` – `sv003` | `Student#Demo2026` | Students SV001 – SV003 |
| `sv004` | `Student#Demo2026` | Student, **disabled** account |
| `ta.khoa` | `Student#Demo2026` | Student **and** Lecturer (multi-role) |
| `newstaff` | `Staff#Demo2026` | Account with no role (default deny) |

These passwords exist only for grading and demonstration. Only their Argon2id
hashes are stored in the database. To regenerate the hashes: `npm run seed`
then `npm run setup-db`.

## 5. Security tests

```bash
npm test
```

- Each run rebuilds a separate database (`DB_TEST_NAME`, default
  `unirecords_test`) from `database/`, so results are repeatable and the demo
  database is never touched.
- 35 tests: the 20 mandatory tests T01–T20 plus 15 original tests T21–T35
  (lockout, cookie flags, CSRF, mass assignment, multi-role, input validation,
  generic error pages, secrets absent from logs, append-only audit log,
  database least privilege).
- Results with identifier, preconditions, role, action, expected result, actual
  result, PASS/FAIL and evidence are written to `evidence/test-results.md` and
  `evidence/test-results.json`.

```bash
npm run evidence
```

Captures the rendered pages required as evidence (users and roles, authorized
and rejected operations, hashed passwords, audit-log entries, test results) to
`evidence/screenshots/` using headless Chromium, and writes `evidence/evidence.txt`.

## 6. Security controls (summary)

| Requirement | Implementation |
|---|---|
| Password hashing | Argon2id (`lib/security.js`); DB `CHECK` rejects non-Argon2id values |
| Generic login errors | Same message for unknown user, wrong password, disabled or locked account |
| Session handling | Random token in `HttpOnly`, `SameSite=Strict` cookie; only its SHA-256 is stored; revoked on logout |
| CSRF | Per-session token required on every POST |
| Server-side authorization | Default-deny permission check on every route (`lib/authz.js`) |
| Record-level authorization | Ownership (`students.user_id`) and course assignment (`course_assignments`) checks |
| SQL injection | Bound parameters (`$1, $2…`) everywhere; LIKE wildcards escaped |
| Input validation / output encoding | `lib/validation.js`; Nunjucks auto-escape; strict Content-Security-Policy |
| Audit log | 8 required event types; append-only (grants + triggers); SHA-256 hash chain verifiable by the auditor |
| Error pages | Generic message and reference id only: no stack trace, SQL or configuration |

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| `npm install` warns that install scripts for `argon2` were blocked | Prebuilt binaries are used, so this is normally harmless. If `argon2` fails to load, run `npm install-scripts approve argon2` and `npm install` again. |
| `EADDRINUSE` when starting | Another program uses the port: change `PORT` in `.env`. |
| `setup_db.sh` cannot connect as `postgres` | Make sure the superuser can log in over TCP (`~/.pgpass` or `PGPASSWORD`), or set `PG_SUPERUSER` in `.env`. |
| Warning "collation version mismatch" | Comes from the local PostgreSQL installation after an OS upgrade; harmless. New databases are created from `template0`. |
| Correct password rejected | The account is locked for 15 minutes after 5 failed logins; run `npm run setup-db` to reset. |
