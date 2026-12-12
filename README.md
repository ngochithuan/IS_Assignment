# University Records System: Secure Access Control

A small web-based University Records System (users, student profiles, courses,
enrollments, grades and a security audit log) secured with role-based and
record-level access control.

**Stack:** Node.js 20+, Express 5, Nunjucks (auto-escaping), PostgreSQL 14+,
Argon2id password hashing. Tests: Mocha + Supertest.

Video demo link: https://drive.google.com/file/d/1lLm5gO__TzeXi-r9x3-1z-sdwFCVX9q3/view?usp=sharing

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

## 2. Prerequisites (once per machine)

| Software | Version | Check with |
|---|---|---|
| Node.js + npm | 20 or newer (22 LTS recommended) | `node -v`, `npm -v` |
| PostgreSQL server + `psql` client | 14 or newer | `psql --version` |
| Git (on Windows: Git for Windows, which includes **Git Bash**) | any | `git --version` |
| Chromium / Google Chrome (optional, for `npm run evidence`) | any | |

`database/setup_db.sh` logs in to PostgreSQL **over TCP** (`-h 127.0.0.1`) as a
superuser, so that superuser needs a password (or a `~/.pgpass` entry).

### Linux (Ubuntu / Debian)

```bash
sudo apt update
sudo apt install -y postgresql postgresql-contrib git
sudo systemctl enable --now postgresql
# Give the superuser a password (TCP logins need one):
sudo -u postgres psql -c "ALTER USER postgres PASSWORD 'choose-a-password';"
# Node.js 22 LTS: install from https://nodejs.org or with nvm (`nvm install 22`).
# The apt package of older Ubuntu releases is too old.
```

Arch Linux: `sudo pacman -S postgresql nodejs npm git`, then
`sudo -iu postgres initdb -D /var/lib/postgres/data`,
`sudo systemctl enable --now postgresql` and the `ALTER USER` command above.

### macOS (Homebrew)

```bash
brew install postgresql@17 node git
brew services start postgresql@17
echo 'export PATH="$(brew --prefix postgresql@17)/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
```

Homebrew creates a superuser named after **your macOS account, without a
password**: in `.env` set `PG_SUPERUSER=<your macOS username>` and leave
`PG_SUPERUSER_PASSWORD` empty. Port 5000 is used by the AirPlay Receiver on
recent macOS versions, so set `PORT=5050`.

### Windows 10 / 11

1. Install Node.js LTS (https://nodejs.org), PostgreSQL (EDB installer from
   https://www.postgresql.org/download/windows/; **remember the password you set
   for `postgres`**) and Git for Windows.
2. Add `C:\Program Files\PostgreSQL\<version>\bin` to the `Path` environment
   variable so that `psql` works, then open a new terminal.
3. Run **all commands below in Git Bash** (the database script is a bash script).
   Alternative: use WSL 2 with Ubuntu and follow the Linux steps.

The repository forces Unix line endings for `*.sh`, `*.sql` and `.env*`
(`.gitattributes`), and the script ignores Windows line endings in `.env`.

## 3. First-time setup after cloning

Run every command from the repository root.

**Step 1 – Get the code**

```bash
git clone https://github.com/ngochithuan/IS_Assignment.git
cd IS_Assignment
```

**Step 2 – Install the dependencies**

```bash
npm install
```

A warning that install scripts for `argon2` were blocked is expected: the
package ships prebuilt binaries for Windows, macOS and Linux.

**Step 3 – Create `.env`**

```bash
cp .env.example .env
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"   # -> value for SECRET_KEY
```

Open `.env` in an editor and set:

| Variable | What to put |
|---|---|
| `PG_SUPERUSER` | `postgres` (Linux, Windows) or your macOS username (Homebrew) |
| `PG_SUPERUSER_PASSWORD` | the superuser password; leave empty to type it when asked |
| `DB_OWNER_PASSWORD` | any new password for the schema owner `uni_owner` |
| `DB_APP_PASSWORD` | any new password for the application account `uni_app` |
| `SECRET_KEY` | the 64-character value printed by the command above |
| `PORT` | `5000`, or another free port such as `5050` |

Use only letters, digits, `-` and `_` in the passwords (the file is read by both
bash and Node.js). The two `DB_*_PASSWORD` accounts are created by the next step;
they do not need to exist beforehand.

**Step 4 – Check that PostgreSQL is reachable**

```bash
psql -h 127.0.0.1 -U postgres -d postgres -c "SELECT version();"
```

(Use your `PG_SUPERUSER` instead of `postgres` on macOS.) If this fails, fix the
PostgreSQL installation first: the next step uses exactly this connection.

**Step 5 – Create the database**

```bash
npm run setup-db
```

Expected output:

```
==> [superuser] roles and database 'unirecords'
==> [superuser] lock down public schema
==> [owner] schema.sql
==> [owner] seed-data.sql
==> [owner] grants.sql (least privilege for uni_app)
==> done: database 'unirecords' ready
```

**Step 6 – Start the application**

```bash
npm start
#    -> Server running on http://localhost:5000   (the PORT from .env)
```

Open `http://localhost:<PORT>/login` and sign in, for example as `sv001` /
`Student#Demo2026` (all accounts in section 4). Stop the server with `Ctrl+C`.

**Step 7 – Optional checks**

```bash
npm test           # 35 passing; uses its own database unirecords_test
npm run evidence   # screenshots in evidence/screenshots/ (needs Chromium/Chrome)
```

### Updating after `git pull`

```bash
git pull
npm install            # dependencies may have changed
npm run setup-db       # only if database/ changed; this RESETS all data
# stop the running server (Ctrl+C), then
npm start
```

`git diff --stat HEAD@{1} -- database/ package.json` shows whether the database
files or the dependencies changed in the last pull.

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
| `setup_db.sh`: `password authentication failed for user "postgres"` or `connection refused` | Run the check of Step 4. Set `PG_SUPERUSER` / `PG_SUPERUSER_PASSWORD` in `.env` correctly (Linux: `ALTER USER postgres PASSWORD ...`; macOS Homebrew: your username, no password). `connection refused`: start PostgreSQL (`systemctl start postgresql`, `brew services start postgresql@17`, or the Windows service *postgresql-x64-NN*). |
| `bash: command not found` or `$'\r': command not found` (Windows) | Run the commands in Git Bash. For a clone made before `.gitattributes` existed, restore the script with Unix line endings: `rm database/setup_db.sh && git checkout -- database/setup_db.sh`. |
| `psql: command not found` | Add the PostgreSQL `bin` folder to `PATH` (see section 2) and open a new terminal. |
| Warning "collation version mismatch" | Comes from the local PostgreSQL installation after an OS upgrade; harmless. New databases are created from `template0`. |
| "500 Internal Server Error" page | The browser only shows a reference id; the server terminal shows `Unhandled error ref=<id> type=<class> code=<code>`. `ECONNREFUSED`: PostgreSQL is not running. `28P01`: `DB_APP_PASSWORD` in `.env` differs from the one used by `setup-db` (run `npm run setup-db` again). `3D000` / `3F000` / `42P01`: database or schema missing (run `npm run setup-db`). `57P01`: the database was reset while the request was running; simply retry. |
| Correct password rejected | The account is locked for 15 minutes after 5 failed logins; run `npm run setup-db` to reset. |
