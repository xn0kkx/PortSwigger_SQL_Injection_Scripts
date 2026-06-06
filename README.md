# PortSwigger SQL Injection Scripts

Scripts developed to automate the resolution of **SQL Injection** labs from the [PortSwigger Web Security Academy](https://portswigger.net/web-security/sql-injection).

Before running any script, fill in the three constants at the top of the file with your lab's values:

```python
TARGET_URL   = "https://<LAB-ID>.web-security-academy.net"
SESSION      = "<your-session-cookie>"      # `session` cookie from your browser
TRACKING_ID  = "<your-tracking-id>"         # current value of the `TrackingId` cookie
```

---

## Scripts

### `blind_sqli_brute.py`

**Lab:** Blind SQL injection with conditional responses

Extracts the `administrator` password by exploiting a boolean-based blind SQL injection in the `TrackingId` cookie. The application returns the string `"Welcome back!"` when the SQL condition is true — this differential behavior is used as the oracle.

The payload is injected as `AND SUBSTRING(password,pos,1)>'char'` and `='char'`, performing a **binary search** over the charset `0-9a-z` for each password position. This reduces the required requests from ~36 to ~6 per character.

It also determines the password length automatically via binary search before starting extraction.

**Database:** PostgreSQL/generic  
**Technique:** Boolean-based blind  
**Oracle:** presence of `"Welcome back!"` in the response body

---

### `error_sqli_password_length.py`

**Lab:** Blind SQL injection with conditional errors

Determines the length of the `administrator` password using **conditional error-based** injection in the `TrackingId` cookie against an Oracle database.

The payload uses `CASE WHEN <condition> THEN TO_CHAR(1/0) ELSE '' END`: when the condition is true, the division by zero triggers an HTTP 500 error; when false, the response is 200 OK. This behavior is used as the oracle for a binary search over the password length.

**Database:** Oracle  
**Technique:** Error-based blind  
**Oracle:** HTTP 500 = condition is true

---

### `error_sqli_brute.py`

**Lab:** Blind SQL injection with conditional errors

Extracts the full `administrator` password character by character using the same Oracle conditional error technique as the script above.

Uses binary search over `SUBSTR(password,pos,1)>'char'` and `='char'` to resolve each character in ~6 requests. The expected length is configured via the `PASSWORD_LEN` constant (default: 20).

**Database:** Oracle  
**Technique:** Error-based blind  
**Oracle:** HTTP 500 = condition is true

---

### `timedelay_sqli_password_length.py`

**Lab:** Blind SQL injection with time delays and information retrieval

Determines the `administrator` password length via **time delay** injection in the `TrackingId` cookie against a PostgreSQL database.

The payload uses `';SELECT CASE WHEN (...) THEN pg_sleep(10) ELSE pg_sleep(0) END FROM users--`. The cookie is manually URL-encoded so the `;` does not break the HTTP header. A response time ≥ 7 seconds indicates the condition is true.

Performs a binary search and confirms the result with an `=` check at the end. Includes a linear fallback scan in case of uncertainty.

**Database:** PostgreSQL  
**Technique:** Time-based blind  
**Oracle:** response time ≥ `SLEEP_THRESHOLD` (default: 7s)

---

### `timedelay_sqli_brute.py`

**Lab:** Blind SQL injection with time delays and information retrieval

Extracts the full `administrator` password character by character using the same PostgreSQL time delay technique as the script above.

Uses binary search over `SUBSTRING(password,pos,1)>'char'` and `='char'`, sending the `pg_sleep` payload on each iteration. The expected length is configured via the `PASSWORD_LEN` constant (default: 20).

**Database:** PostgreSQL  
**Technique:** Time-based blind  
**Oracle:** response time ≥ `SLEEP_THRESHOLD` (default: 7s)
