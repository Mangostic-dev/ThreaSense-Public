# Security Policy

ThreaSense handles personal data, so please report suspected vulnerabilities
privately.

## Reporting a vulnerability

Do **not** open a public GitHub issue for a security problem.

Send a private report to the repository owner through GitHub's **Security →
Report a vulnerability** feature. Include:

- A short description of the issue and its impact.
- Steps to reproduce it.
- The affected version or commit.
- Any suggested mitigation.

Please avoid including real resident data, passwords, encryption keys, or
database backups in the report. Use synthetic records and a throwaway database.

## Scope

In scope:

- Authentication, session handling, CSRF, and access control.
- Encryption of personal data at rest.
- CSV import/export, PDF generation, and file upload handling.
- Secret loading and first-run provisioning.
- SQL injection, XSS, template injection, and path traversal.
- Data exposure through logs, errors, caches, or backups.

Out of scope:

- Vulnerabilities that require physical access to an unlocked deployment PC.
- Social engineering of barangay staff.
- Denial of service against a single-office installation.
- Issues in vendored third-party libraries without a practical fix path
  (report them upstream as well).

## Supported versions

This is a single-track project; security fixes target the latest commit on
`main`. Older snapshots and unmaintained forks are not supported.
