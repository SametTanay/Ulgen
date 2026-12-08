# Antigravity Scan Report

- Target: `http://127.0.0.1:8081/`
- Generated: `2026-12-08T21:03:56+03:00`
- Findings: `31`
- Highest Risk: `High`

## Summary

| Severity | Count |
| --- | ---: |
| High | 9 |
| Medium | 5 |
| Low | 4 |
| Info | 13 |

## Findings

### 1. Boolean-based SQL injection

- Severity: `High`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8081/vulnerabilities/sqli_blind/`
- Evidence: GET /vulnerabilities/sqli_blind/ [id] payload="1' AND '1'='1 / 1' AND '1'='2"; true condition matches the baseline, false condition differs (confirmed twice)
- AI: `7.0` database error markers found category=potential_application_error action=manual_review

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/sqli_blind/` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /vulnerabilities/sqli_blind/ [id] payload="1' AND '1'='1 / 1' AND '1'='2"; true condition matches the baseline, false condition differs (confirmed twice)
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Use parameterized queries or prepared statements everywhere, never build SQL from strings, and return generic error pages.

### 2. OS command injection (time-based)

- Severity: `High`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8081/vulnerabilities/exec/`
- Evidence: POST /vulnerabilities/exec/ [ip] payload="127.0.0.1;sleep 4"; response took 7.13s and 7.14s with delay 4s, 3.151s with delay 0 (baseline 3.142s)
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/exec/` using a normal browser or the scanner output context.
3. Verify the observed evidence: POST /vulnerabilities/exec/ [ip] payload="127.0.0.1;sleep 4"; response took 7.13s and 7.14s with delay 4s, 3.151s with delay 0 (baseline 3.142s)
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Avoid shell calls with user input; use library APIs or exec with an argument list and a strict allow-list.

### 3. Password form served over HTTP

- Severity: `High`
- Module: `A07 Authentication Failures`
- URL: `http://127.0.0.1:8081/vulnerabilities/brute/`
- Evidence: password is sent to http://127.0.0.1:8081/vulnerabilities/brute/ without TLS
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/brute/` using a normal browser or the scanner output context.
3. Verify the observed evidence: password is sent to http://127.0.0.1:8081/vulnerabilities/brute/ without TLS
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Enforce HTTPS, keep certificates valid, disable weak protocols, and enable HSTS where appropriate.

### 4. Password form served over HTTP

- Severity: `High`
- Module: `A07 Authentication Failures`
- URL: `http://127.0.0.1:8081/vulnerabilities/captcha/`
- Evidence: password is sent to http://127.0.0.1:8081/vulnerabilities/captcha/ without TLS
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/captcha/` using a normal browser or the scanner output context.
3. Verify the observed evidence: password is sent to http://127.0.0.1:8081/vulnerabilities/captcha/ without TLS
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Enforce HTTPS, keep certificates valid, disable weak protocols, and enable HSTS where appropriate.

### 5. Password form served over HTTP

- Severity: `High`
- Module: `A07 Authentication Failures`
- URL: `http://127.0.0.1:8081/vulnerabilities/csrf/`
- Evidence: password is sent to http://127.0.0.1:8081/vulnerabilities/csrf/ without TLS
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/csrf/` using a normal browser or the scanner output context.
3. Verify the observed evidence: password is sent to http://127.0.0.1:8081/vulnerabilities/csrf/ without TLS
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Enforce HTTPS, keep certificates valid, disable weak protocols, and enable HSTS where appropriate.

### 6. Path traversal / local file inclusion

- Severity: `High`
- Module: `A01 Broken Access Control`
- URL: `http://127.0.0.1:8081/vulnerabilities/fi/`
- Evidence: GET /vulnerabilities/fi/ [page] payload=../../../../../../../../etc/passwd returned the contents of a system file

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/fi/` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /vulnerabilities/fi/ [page] payload=../../../../../../../../etc/passwd returned the contents of a system file
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Review the affected endpoint, confirm expected behavior, and apply least-privilege and secure-by-default configuration.

### 7. Plain HTTP target

- Severity: `High`
- Module: `A04 Cryptographic Failures`
- URL: `http://127.0.0.1:8081/`
- Evidence: target URL does not use HTTPS
- AI: `7.0` database error markers found category=potential_application_error action=manual_review

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/` using a normal browser or the scanner output context.
3. Verify the observed evidence: target URL does not use HTTPS
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Enforce HTTPS, keep certificates valid, disable weak protocols, and enable HSTS where appropriate.

### 8. SQL error triggered by quote (error-based SQLi)

- Severity: `High`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8081/vulnerabilities/brute/`
- Evidence: GET /vulnerabilities/brute/ [username] payload="test'"; database error appears only with the quote
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/brute/` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /vulnerabilities/brute/ [username] payload="test'"; database error appears only with the quote
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Use parameterized queries or prepared statements everywhere, never build SQL from strings, and return generic error pages.

### 9. SQL error triggered by quote (error-based SQLi)

- Severity: `High`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8081/vulnerabilities/sqli/`
- Evidence: GET /vulnerabilities/sqli/ [id] payload="1'"; database error appears only with the quote
- AI: `7.0` database error markers found category=potential_application_error action=manual_review

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/sqli/` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /vulnerabilities/sqli/ [id] payload="1'"; database error appears only with the quote
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Use parameterized queries or prepared statements everywhere, never build SQL from strings, and return generic error pages.

### 10. Directory listing enabled

- Severity: `Medium`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8081/config/`
- Evidence: auto-index page exposes the directory contents
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/config/` using a normal browser or the scanner output context.
3. Verify the observed evidence: auto-index page exposes the directory contents
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Disable automatic directory indexes (Options -Indexes, autoindex off) and remove files that should not be public.

### 11. Exposed phpinfo page

- Severity: `Medium`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8081/phpinfo.php`
- Evidence: phpinfo output is publicly reachable
- AI: `7.0` database error markers found category=potential_application_error action=manual_review

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/phpinfo.php` using a normal browser or the scanner output context.
3. Verify the observed evidence: phpinfo output is publicly reachable
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Review the affected endpoint, confirm expected behavior, and apply least-privilege and secure-by-default configuration.

### 12. No brute-force protection observed

- Severity: `Medium`
- Module: `A07 Authentication Failures`
- URL: `http://127.0.0.1:8081/vulnerabilities/brute/`
- Evidence: 6 failed logins for a non-existent user got statuses 200,200,200,200,200,200 with no throttling, lockout or CAPTCHA
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/brute/` using a normal browser or the scanner output context.
3. Verify the observed evidence: 6 failed logins for a non-existent user got statuses 200,200,200,200,200,200 with no throttling, lockout or CAPTCHA
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Throttle failed logins per account and per IP, add progressive delays or CAPTCHA, and alert on bursts.

### 13. Reflected XSS (unencoded HTML special characters)

- Severity: `Medium`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8081/vulnerabilities/csp/`
- Evidence: POST /vulnerabilities/csp/ [include] payload="agx7aa927df\"'<agx>"; quote and angle brackets are reflected without encoding
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/csp/` using a normal browser or the scanner output context.
3. Verify the observed evidence: POST /vulnerabilities/csp/ [include] payload="agx7aa927df\"'<agx>"; quote and angle brackets are reflected without encoding
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Encode output for its HTML, attribute or JavaScript context, validate input, and add a strict Content-Security-Policy.

### 14. Reflected XSS (unencoded HTML special characters)

- Severity: `Medium`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8081/vulnerabilities/xss_r/`
- Evidence: GET /vulnerabilities/xss_r/ [name] payload="agxc8bea872\"'<agx>"; quote and angle brackets are reflected without encoding
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/xss_r/` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /vulnerabilities/xss_r/ [name] payload="agxc8bea872\"'<agx>"; quote and angle brackets are reflected without encoding
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Encode output for its HTML, attribute or JavaScript context, validate input, and add a strict Content-Security-Policy.

### 15. External script without SRI

- Severity: `Low`
- Module: `A08 Integrity Failures`
- URL: `http://127.0.0.1:8081/vulnerabilities/captcha/`
- Evidence: <script src='https://www.google.com/recaptcha/api.js'>
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/captcha/` using a normal browser or the scanner output context.
3. Verify the observed evidence: <script src='https://www.google.com/recaptcha/api.js'>
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Pin trusted dependencies, update outdated libraries, and use Subresource Integrity for third-party scripts.

### 16. Login form without anti-CSRF token

- Severity: `Low`
- Module: `A07 Authentication Failures`
- URL: `http://127.0.0.1:8081/vulnerabilities/brute/`
- Evidence: no csrf/token/nonce field in the password form; check for SameSite cookies or other login CSRF protection (also on 2 other URL(s))
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/brute/` using a normal browser or the scanner output context.
3. Verify the observed evidence: no csrf/token/nonce field in the password form; check for SameSite cookies or other login CSRF protection (also on 2 other URL(s))
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Add a per-session anti-CSRF token to state-changing forms and set SameSite on session cookies.

### 17. Missing X-Content-Type-Options header

- Severity: `Low`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8081/`
- Evidence: response does not include X-Content-Type-Options
- AI: `7.0` database error markers found category=potential_application_error action=manual_review

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/` using a normal browser or the scanner output context.
3. Verify the observed evidence: response does not include X-Content-Type-Options
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Add the missing security header with an application-wide policy and verify it on all relevant responses.

### 18. Missing X-Frame-Options header

- Severity: `Low`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8081/`
- Evidence: response does not include X-Frame-Options
- AI: `7.0` database error markers found category=potential_application_error action=manual_review

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/` using a normal browser or the scanner output context.
3. Verify the observed evidence: response does not include X-Frame-Options
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Add the missing security header with an application-wide policy and verify it on all relevant responses.

### 19. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8081/.htaccess`
- Evidence: HTTP 403, 295 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/.htaccess` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 403, 295 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 20. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8081/.htpasswd`
- Evidence: HTTP 403, 295 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/.htpasswd` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 403, 295 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 21. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8081/CHANGELOG.md`
- Evidence: HTTP 200, 7296 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/CHANGELOG.md` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 200, 7296 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 22. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8081/README.md`
- Evidence: HTTP 200, 9180 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/README.md` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 200, 9180 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 23. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8081/config`
- Evidence: HTTP 301, 314 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/config` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 301, 314 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 24. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8081/config/`
- Evidence: HTTP 200, 1385 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/config/` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 200, 1385 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 25. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8081/login.php`
- Evidence: HTTP 200, 1523 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/login.php` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 200, 1523 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 26. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8081/phpinfo.php`
- Evidence: HTTP 200, 90809 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/phpinfo.php` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 200, 90809 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 27. Discovered path

- Severity: `Info`
- Module: `Recon`
- URL: `http://127.0.0.1:8081/setup.php`
- Evidence: HTTP 200, 5439 bytes

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/setup.php` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 200, 5439 bytes
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 28. Protected path discovered

- Severity: `Info`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8081/.htaccess`
- Evidence: HTTP 403: exists but requires authorization; test access control with valid sessions (also on 1 other URL(s))
- AI: `2.0` path exists but access is denied category=access_control action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/.htaccess` using a normal browser or the scanner output context.
3. Verify the observed evidence: HTTP 403: exists but requires authorization; test access control with valid sessions (also on 1 other URL(s))
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Confirm the resource is meant to be public and is covered by the test plan.

### 29. Reflected parameter detected

- Severity: `Info`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8081/vulnerabilities/csp/`
- Evidence: POST /vulnerabilities/csp/ [include] reflects a benign marker; test the output context
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/csp/` using a normal browser or the scanner output context.
3. Verify the observed evidence: POST /vulnerabilities/csp/ [include] reflects a benign marker; test the output context
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Review the affected endpoint, confirm expected behavior, and apply least-privilege and secure-by-default configuration.

### 30. Reflected parameter detected

- Severity: `Info`
- Module: `A05 Injection`
- URL: `http://127.0.0.1:8081/vulnerabilities/xss_r/`
- Evidence: GET /vulnerabilities/xss_r/ [name] reflects a benign marker; test the output context
- AI: `1.0` no strong suspicious markers category=benign action=continue

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/vulnerabilities/xss_r/` using a normal browser or the scanner output context.
3. Verify the observed evidence: GET /vulnerabilities/xss_r/ [name] reflects a benign marker; test the output context
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Review the affected endpoint, confirm expected behavior, and apply least-privilege and secure-by-default configuration.

### 31. Server header disclosure

- Severity: `Info`
- Module: `A02 Security Misconfiguration`
- URL: `http://127.0.0.1:8081/`
- Evidence: Server: Apache/2.4.25 (Debian)
- AI: `7.0` database error markers found category=potential_application_error action=manual_review

**Proof of Concept**

1. Confirm the target URL is inside the authorized test scope.
2. Open `http://127.0.0.1:8081/` using a normal browser or the scanner output context.
3. Verify the observed evidence: Server: Apache/2.4.25 (Debian)
4. Avoid destructive actions; use the result as a validation lead for manual review.

**Recommended Remediation**

Add the missing security header with an application-wide policy and verify it on all relevant responses.

