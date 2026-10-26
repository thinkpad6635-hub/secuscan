# Data dictionary

SecuScan has four tables. The names and columns follow the college data
dictionary; `users.is_active` is the one explicitly allowed extra column. The
schema is created by SQLAlchemy (`db.create_all()`) and works on SQLite and
PostgreSQL. SQLite is the default.

## Enumerations used by the application

| Field | Allowed values |
|---|---|
| `users.role` | `user`, `admin` |
| `scans.status` | `queued`, `running`, `completed`, `failed` |
| `findings.severity` | `critical`, `high`, `medium`, `low` (stored lowercase) |
| Scanner module keys (not stored) | `crawl`, `sqli`, `xss`, `headers`, `cve`, `done` |

## `users`

One row per account.

| Column | Type | Null | Default | Constraints / notes |
|---|---|---|---|---|
| `user_id` | Integer | No | auto-increment | Primary key. |
| `username` | String(50) | No | - | Unique. Validated as 3-50 letters, numbers, `.`, `-`, `_`. |
| `email` | String(100) | No | - | Unique. Stored trimmed and lowercase. |
| `password_hash` | String(255) | No | - | Werkzeug `scrypt` hash; never returned by the API. |
| `role` | String(20) | No | `user` | Application check: `user` or `admin`. |
| `created_at` | DateTime(timezone=True) | No | `utcnow()` | Set by the application in UTC. |
| `is_active` | Boolean | No | `true` | **Extra column allowed by the brief.** Inactive users cannot log in. |

Relationships: one user has many scans (`User.scans`). The ORM deletes that
user's scans and findings if a user object is deleted. There is no user-delete
API.

## `scans`

One row per submitted scan request.

| Column | Type | Null | Default | Constraints / notes |
|---|---|---|---|---|
| `scan_id` | Integer | No | auto-increment | Primary key. |
| `user_id` | Integer | No | - | FK to `users.user_id`, indexed. |
| `target_url` | String(255) | No | - | Normalised URL; creation rejects URLs over 255 characters. |
| `status` | String(20) | No | `queued` | Indexed. Updated by the background runner. |
| `started_at` | DateTime(timezone=True) | Yes | `NULL` | Set when the worker starts. |
| `completed_at` | DateTime(timezone=True) | Yes | `NULL` | Set on completion or failure. |

Relationships: belongs to one user; has many findings (`cascade="all,
delete-orphan"`). Deleting a scan deletes its findings.

## `findings`

One row per issue found by one scan.

| Column | Type | Null | Default | Constraints / notes |
|---|---|---|---|---|
| `finding_id` | Integer | No | auto-increment | Primary key. |
| `scan_id` | Integer | No | - | FK to `scans.scan_id`, indexed, `ON DELETE CASCADE`. |
| `vuln_type` | String(50) | No | - | Canonical type; must match a remediation key. |
| `severity` | String(20) | No | - | `critical`, `high`, `medium` or `low`. |
| `location` | String(255) | No | - | URL plus parameter/form/cookie context; clipped to 255 characters when saved. |
| `description` | Text | No | - | Evidence and plain-English explanation. |

Canonical `vuln_type` values used by the scanner and remediation seed:

1. `SQL Injection`
2. `Reflected XSS`
3. `Missing Content-Security-Policy`
4. `Missing X-Frame-Options`
5. `Missing Strict-Transport-Security`
6. `Missing X-Content-Type-Options`
7. `Missing Referrer-Policy`
8. `Insecure Cookie Flags`
9. `Server Version Disclosure`
10. `Outdated Library`

## `remediations`

The built-in fix knowledge base. It is seeded on first development startup and
by the `seed-remediations` CLI command.

| Column | Type | Null | Default | Constraints / notes |
|---|---|---|---|---|
| `remediation_id` | Integer | No | auto-increment | Primary key. |
| `vuln_type` | String(50) | No | - | Unique. Matches a finding's `vuln_type`. |
| `fix_summary` | String(255) | No | - | Short action the student can explain. |
| `code_example` | Text | No | - | Illustrative fix; may be language-specific. |
| `reference_link` | String(255) | No | - | Documentation URL from the seed data. |

## Relationship summary

```text
users 1 ─── * scans 1 ─── * findings
remediations.vuln_type ─── findings.vuln_type   (application-level join)
```

`remediations` is not a database foreign key because findings store a
human-readable canonical string; the lookup service resolves it by value.

## Storage notes

- All timestamps are created in UTC by `models.utcnow()`.
- SQLite runs with foreign keys enabled, WAL journaling and a 30-second busy
  timeout so the request thread and scan worker can share the file.
- The test suite uses a unique temporary SQLite file per app so worker threads
  and the test thread see the same data, then deletes it.
- `instance/`, `*.db` and `.env` are git-ignored.
