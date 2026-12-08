# Antigravity Scan Report

- Target: `http://127.0.0.1:8099/`
- Generated: `2026-12-08T21:10:53+03:00`
- Findings: `37`
- Highest Risk: `High`

## Summary

| Severity | Count |
| --- | ---: |
| High | 10 |
| Medium | 7 |
| Low | 6 |
| Info | 14 |

## Findings

### 1. CORS reflects arbitrary origin with credentials

- Severity: `High`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8099/`
- Evidence: Access-Control-Allow-Origin: https://ag-cors-check.example; Access-Control-Allow-Credentials: true
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/` using a normal browser or the scanner output context.
3. Verify the observed evidence: Access-Control-Allow-Origin: https://ag-cors-check.example; Access-Control-Allow-Credentials: true
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Return Access-Control-Allow-Origin only for an explicit allow-list of origins and never with credentials for reflected or null origins.

### 2. Exposed Git metadata

- Severity: `High`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8099/.git/HEAD`
- Evidence: public .git/HEAD returned repository metadata
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/.git/HEAD` using a normal browser or the scanner output context.
3. Verify the observed evidence: public .git/HEAD returned repository metadata
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Review the affected endpoint, confirm expected behavior, and apply least-privilege and secure-by-default configuration.

### 3. OS command injection (time-based)

- Severity: `High`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8099/ping`
- Evidence: GET /ping [host] payload="127.0.0.1;sleep 4"; response took 4.556s and 4.684s with delay 4s, 570ms with delay 0 (baseline 632ms)

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/ping` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /ping [host] payload="127.0.0.1;sleep 4"; response took 4.556s and 4.684s with delay 4s, 570ms with delay 0 (baseline 632ms)
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Avoid shell calls with user input; use library APIs or exec with an argument list and a strict allow-list.

### 4. Password form served over HTTP

- Severity: `High`
- Module: `A07 Authentication Failures`
- URL: `http://127.0.0.1:8099/login`
- Evidence: login-like page contains a password field without HTTPS
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/login` using a normal browser or the scanner output context.
3. Verify the observed evidence: login-like page contains a password field without HTTPS
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Enforce HTTPS, keep certificates valid, disable weak protocols, and enable HSTS where appropriate.

### 5. Password form served over HTTP

- Severity: `High`
- Module: `A07 Authentication Failures`
- URL: `http://127.0.0.1:8099/login`
- Evidence: password is sent to http://127.0.0.1:8099/login without TLS
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/login` using a normal browser or the scanner output context.
3. Verify the observed evidence: password is sent to http://127.0.0.1:8099/login without TLS
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Enforce HTTPS, keep certificates valid, disable weak protocols, and enable HSTS where appropriate.

### 6. Plain HTTP target

- Severity: `High`
- Module: `A04 Cryptographic Failures`
- URL: `http://127.0.0.1:8099/`
- Evidence: target URL does not use HTTPS
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/` using a normal browser or the scanner output context.
3. Verify the observed evidence: target URL does not use HTTPS
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Enforce HTTPS, keep certificates valid, disable weak protocols, and enable HSTS where appropriate.

### 7. SQL error triggered by quote (error-based SQLi)

- Severity: `High`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8099/go`
- Evidence: GET /go [next] payload="/products?id=2'"; database error appears only with the quote (after a redirect, at /products)

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/go` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /go [next] payload="/products?id=2'"; database error appears only with the quote (after a redirect, at /products)
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Use parameterized queries or prepared statements everywhere, never build SQL from strings, and return generic error pages.

### 8. SQL error triggered by quote (error-based SQLi)

- Severity: `High`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8099/products`
- Evidence: GET /products [id] payload="1'"; database error appears only with the quote

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/products` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /products [id] payload="1'"; database error appears only with the quote
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Use parameterized queries or prepared statements everywhere, never build SQL from strings, and return generic error pages.

### 9. Sensitive file exposed

- Severity: `High`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8099/backup.sql`
- Evidence: HTTP 200, 55 bytes; file name suggests backups, secrets or configuration
- AI: `7.0` database error markers found category=potential_application_error action=manual_review

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/backup.sql` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 200, 55 bytes; file name suggests backups, secrets or configuration
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Remove backups, dumps and configuration files from the web root and rotate any secret they contained.

### 10. Server-side template injection

- Severity: `High`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8099/greet`
- Evidence: GET /greet [name] payload="{{1337*1337}}"; template expression was evaluated to 1787569

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/greet` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /greet [name] payload="{{1337*1337}}"; template expression was evaluated to 1787569
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Never render user input as a template; pass it as data to a fixed template and use a sandboxed engine.

### 11. Business value in hidden form field

- Severity: `Medium`
- Module: `A06 Insecure Design`
- URL: `http://127.0.0.1:8099/checkout`
- Evidence: hidden field price=120 is sent by the client; tamper with it to test server-side enforcement
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/checkout` using a normal browser or the scanner output context.
3. Verify the observed evidence: hidden field price=120 is sent by the client; tamper with it to test server-side enforcement
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Compute prices, roles and other business values on the server; treat any client-sent value as untrusted.

### 12. Directory listing enabled

- Severity: `Medium`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8099/backup/`
- Evidence: auto-index page exposes the directory contents
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/backup/` using a normal browser or the scanner output context.
3. Verify the observed evidence: auto-index page exposes the directory contents
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Disable automatic directory indexes (Options -Indexes, autoindex off) and remove files that should not be public.

### 13. No brute-force protection observed

- Severity: `Medium`
- Module: `A07 Authentication Failures`
- URL: `http://127.0.0.1:8099/login`
- Evidence: 6 failed logins for a non-existent user got statuses 200,200,200,200,200,200 with no throttling, lockout or CAPTCHA
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/login` using a normal browser or the scanner output context.
3. Verify the observed evidence: 6 failed logins for a non-existent user got statuses 200,200,200,200,200,200 with no throttling, lockout or CAPTCHA
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Throttle failed logins per account and per IP, add progressive delays or CAPTCHA, and alert on bursts.

### 14. Open redirect

- Severity: `Medium`
- Module: `A01 Broken Access Control`
- URL: `http://127.0.0.1:8099/go`
- Evidence: GET /go [next] payload=https://example.org/ag-redirect-bbe5974a -> Location: https://example.org/ag-redirect-bbe5974a

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/go` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /go [next] payload=https://example.org/ag-redirect-bbe5974a -> Location: https://example.org/ag-redirect-bbe5974a
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Redirect only to relative paths or an allow-list of hosts; reject absolute and protocol-relative URLs from parameters.

### 15. Reflected XSS (unencoded HTML special characters)

- Severity: `Medium`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8099/search`
- Evidence: GET /search [q] payload="agx26b0f462\"'<agx>"; quote and angle brackets are reflected without encoding

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/search` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /search [q] payload="agx26b0f462\"'<agx>"; quote and angle brackets are reflected without encoding
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Encode output for its HTML, attribute or JavaScript context, validate input, and add a strict Content-Security-Policy.

### 16. Unhandled exception on malformed input

- Severity: `Medium`
- Module: `A10 Exceptional Conditions`
- URL: `http://127.0.0.1:8099/api/items`
- Evidence: GET /api/items [category]: array instead of scalar returned HTTP Internal Server Error with runtime error details

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/api/items` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /api/items [category]: array instead of scalar returned HTTP Internal Server Error with runtime error details
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Validate input types and lengths, catch parsing errors, return 4xx for bad input and log details server-side only.

### 17. Vulnerable JavaScript library: jquery 1.12.4

- Severity: `Medium`
- Module: `A03 Software Supply Chain Failures`
- URL: `http://127.0.0.1:8099/`
- Evidence: jquery 1.12.4 from https://code.jquery.com/jquery-1.12.4.min.js has 4 known advisories (OSV.dev): CVE-2019-11358 (Medium), CVE-2020-11022 (Medium), CVE-2020-11023 (Medium), CVE-2015-9251 (Medium); upgrade to a patched release
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/` using a normal browser or the scanner output context.
3. Verify the observed evidence: jquery 1.12.4 from https://code.jquery.com/jquery-1.12.4.min.js has 4 known advisories (OSV.dev): CVE-2019-11358 (Medium), CVE-2020-11022 (Medium), CVE-2020-11023 (Medium), CVE-2015-9251 (Medium); upgrade to a patched release
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Pin trusted dependencies, update outdated libraries, and use Subresource Integrity for third-party scripts.

### 18. Cookie missing HttpOnly

- Severity: `Low`
- Module: `A07 Authentication Failures`
- URL: `http://127.0.0.1:8099/`
- Evidence: labsession lacks HttpOnly
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/` using a normal browser or the scanner output context.
3. Verify the observed evidence: labsession lacks HttpOnly
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Set Secure, HttpOnly, and SameSite attributes according to the session sensitivity and deployment scheme.

### 19. Cookie missing SameSite

- Severity: `Low`
- Module: `A07 Authentication Failures`
- URL: `http://127.0.0.1:8099/`
- Evidence: labsession lacks SameSite
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/` using a normal browser or the scanner output context.
3. Verify the observed evidence: labsession lacks SameSite
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Set Secure, HttpOnly, and SameSite attributes according to the session sensitivity and deployment scheme.

### 20. External script without SRI

- Severity: `Low`
- Module: `A08 Integrity Failures`
- URL: `http://127.0.0.1:8099/`
- Evidence: <script src="https://code.jquery.com/jquery-1.12.4.min.js"> (also on 7 other URL(s))
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/` using a normal browser or the scanner output context.
3. Verify the observed evidence: <script src="https://code.jquery.com/jquery-1.12.4.min.js"> (also on 7 other URL(s))
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Pin trusted dependencies, update outdated libraries, and use Subresource Integrity for third-party scripts.

### 21. Login form without anti-CSRF token

- Severity: `Low`
- Module: `A07 Authentication Failures`
- URL: `http://127.0.0.1:8099/login`
- Evidence: no csrf/token/nonce field in the password form; check for SameSite cookies or other login CSRF protection
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/login` using a normal browser or the scanner output context.
3. Verify the observed evidence: no csrf/token/nonce field in the password form; check for SameSite cookies or other login CSRF protection
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Add a per-session anti-CSRF token to state-changing forms and set SameSite on session cookies.

### 22. Missing X-Content-Type-Options header

- Severity: `Low`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8099/`
- Evidence: response does not include X-Content-Type-Options
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/` using a normal browser or the scanner output context.
3. Verify the observed evidence: response does not include X-Content-Type-Options
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Add the missing security header with an application-wide policy and verify it on all relevant responses.

### 23. Missing X-Frame-Options header

- Severity: `Low`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8099/`
- Evidence: response does not include X-Frame-Options
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/` using a normal browser or the scanner output context.
3. Verify the observed evidence: response does not include X-Frame-Options
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Add the missing security header with an application-wide policy and verify it on all relevant responses.

### 24. Admin interface reachable

- Severity: `Info`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8099/admin/`
- Evidence: admin-like path returned HTTP 403
- AI: `2.0` path exists but access is denied category=access_control action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/admin/` using a normal browser or the scanner output context.
3. Verify the observed evidence: admin-like path returned HTTP 403
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Review the affected endpoint, confirm expected behavior, and apply least-privilege and secure-by-default configuration.

### 25. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8099/admin`
- Evidence: HTTP 307, 43 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/admin` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 307, 43 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 26. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8099/admin/`
- Evidence: HTTP 403, 10 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/admin/` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 403, 10 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 27. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8099/admin/login`
- Evidence: HTTP 403, 10 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/admin/login` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 403, 10 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 28. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8099/backup`
- Evidence: HTTP 307, 44 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/backup` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 307, 44 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 29. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8099/backup.sql`
- Evidence: HTTP 200, 55 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/backup.sql` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 200, 55 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 30. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8099/backup/`
- Evidence: HTTP 200, 143 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/backup/` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 200, 143 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 31. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8099/login`
- Evidence: HTTP 200, 627 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/login` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 200, 627 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 32. Out-of-band SSRF probe sent

- Severity: `Info`
- Module: `A01 Broken Access Control`
- URL: `http://127.0.0.1:8099/go`
- Evidence: token=a011c875612 point=GET /go [next]; check the OAST server for DNS/HTTP interactions

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/go` using a normal browser or the scanner output context.
3. Verify the observed evidence: token=a011c875612 point=GET /go [next]; check the OAST server for DNS/HTTP interactions
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Check the OAST server for interactions; if confirmed, fetch only allow-listed hosts and block internal address ranges.

### 33. Protected path discovered

- Severity: `Info`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8099/admin/`
- Evidence: HTTP 403: exists but requires authorization; test access control with valid sessions (also on 1 other URL(s))
- AI: `2.0` path exists but access is denied category=access_control action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/admin/` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 403: exists but requires authorization; test access control with valid sessions (also on 1 other URL(s))
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 34. Reflected parameter detected

- Severity: `Info`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8099/api/items`
- Evidence: GET /api/items [category] reflects a benign marker; test the output context

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/api/items` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /api/items [category] reflects a benign marker; test the output context
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Review the affected endpoint, confirm expected behavior, and apply least-privilege and secure-by-default configuration.

### 35. Reflected parameter detected

- Severity: `Info`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8099/greet`
- Evidence: GET /greet [name] reflects a benign marker; test the output context

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/greet` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /greet [name] reflects a benign marker; test the output context
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Review the affected endpoint, confirm expected behavior, and apply least-privilege and secure-by-default configuration.

### 36. Reflected parameter detected

- Severity: `Info`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8099/ping`
- Evidence: GET /ping [host] reflects a benign marker; test the output context

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/ping` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /ping [host] reflects a benign marker; test the output context
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Review the affected endpoint, confirm expected behavior, and apply least-privilege and secure-by-default configuration.

### 37. Reflected parameter detected

- Severity: `Info`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8099/search`
- Evidence: GET /search [q] reflects a benign marker; test the output context

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8099/search` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /search [q] reflects a benign marker; test the output context
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Review the affected endpoint, confirm expected behavior, and apply least-privilege and secure-by-default configuration.

