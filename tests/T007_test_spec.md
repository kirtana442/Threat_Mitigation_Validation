# Cryptography: TLS Version Enforcement

## Threat Summary

The threat is the continued support of TLS 1.2 and older protocol versions, which enables downgrade attacks and weaker cipher suite negotiation. An attacker positioned between the client and server can force a fallback to TLS 1.2 or below, then exploit known cryptographic weaknesses in those protocol versions or their associated cipher suites. This is particularly critical on payment and authentication flows where session tokens, credentials, or financial data could be compromised. Real-world attacks exploiting TLS downgrade vectors include the POODLE attack (forcing fallback to SSL 3.0) and the Raccoon attack (TLS 1.2 Diffie‑Hellman weakness).

## Mitigation Summary

The control implemented is the enforcement of TLS 1.3 as the minimum protocol version on Azure Application Gateway and API Management, with all older versions (TLS 1.0–1.2) disabled. AEAD‑only cipher suites (AES‑GCM, ChaCha20‑Poly1305) are configured to eliminate padding oracle attack vectors. HTTP Strict Transport Security (HSTS) is enabled with a max‑age of 31536000 seconds (one year) and includeSubDomains directive to prevent SSL stripping attacks. Certificate pinning is implemented in mobile applications to resist man‑in‑the‑middle interception, even when an attacker controls a trusted CA.

## Pre‑conditions

1. Azure Application Gateway or API Management instance is deployed and accessible.
2. TLS policy is configured to enforce TLS 1.3 minimum (TLS 1.0–1.2 disabled).
3. AEAD‑only cipher suites (AES‑GCM, ChaCha20‑Poly1305) are configured.
4. HSTS header is configured with max‑age=31536000; includeSubDomains.
5. Mobile app has certificate pinning implemented.
6. Test device (Android/iOS) has Burp Suite CA certificate installed and proxy configured.
7. OpenSSL, curl, nmap, and testssl.sh are installed on the testing machine.
8. Diagnostic logging is enabled on Azure Application Gateway/API Management (access logs, error logs).

## Test Cases

### TC‑TLS‑01: Attempt TLS 1.2 Handshake

- **Type:** Negative (attempts to exploit the old vulnerability)
- **Approach:** Use OpenSSL to force a TLS 1.2 connection attempt. An attacker would use this technique during reconnaissance to probe for downgrade opportunities. The server must reject TLS 1.2 entirely.
- **Steps:**
    1. Execute: `openssl s_client -connect api.example.com:443 -tls1_2`
    2. Observe the handshake output.
- **Expected Result:** Handshake failure with an error indicating version rejection.
- **Pass Criteria:** TLS 1.2 is completely rejected; no successful handshake is completed.
- **Tools/Commands:**
    ```bash
    openssl s_client -connect api.example.com:443 -tls1_2
    ```
- **Simulated Output (Pass):**
    ```
    CONNECTED(00000003)
    140712345678912:error:1409442E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:ssl/record/rec_layer_s3.c:1543:SSL alert number 70
    ---
    no peer certificate available
    ---
    New, (NONE), Cipher is (NONE)
    ```
    **Highlighted terms:** `tlsv1 alert protocol version`, `Cipher is (NONE)`
- **Simulated Output (Fail):**
    ```
    SSL handshake has read 3456 bytes and written 345 bytes
    New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256
    Protocol  : TLSv1.2
    ```
- **Logs to be stored:** Complete terminal output; Azure Application Gateway access log entry showing rejection (e.g., `sslProtocol: TLSv1.2`, `httpStatus: 400`).
- **SIEM Trigger Example (only for this test case):**
    - **Alert:** `TLS_DOWNGRADE_ATTEMPT_DETECTED`, severity `MEDIUM`, trigger when `sslProtocol` = `TLSv1.2` and `httpStatus` = `400`.

### TC‑TLS‑02: Attempt TLS 1.0 Handshake

- **Type:** Negative (proves legacy protocols are disabled)
- **Approach:** Use OpenSSL to force TLS 1.0 and TLS 1.1 connection attempts. TLS 1.0 is vulnerable to BEAST; TLS 1.1 has renegotiation flaws.
- **Steps:**
    1. Execute: `openssl s_client -connect api.example.com:443 -tls1`
    2. Execute: `openssl s_client -connect api.example.com:443 -tls1_1`
- **Expected Result:** Both commands fail with handshake errors.
- **Pass Criteria:** TLS 1.0 and TLS 1.1 are completely disabled.
- **Tools/Commands:**
    ```bash
    openssl s_client -connect api.example.com:443 -tls1
    openssl s_client -connect api.example.com:443 -tls1_1
    ```
- **Simulated Output (Pass for TLS 1.0):**
    ```
    CONNECTED(00000003)
    140712345678912:error:1409442E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version
    New, (NONE), Cipher is (NONE)
    ```
- **Logs to be stored:** Terminal outputs; Azure App Gateway error log entries.

### TC‑TLS‑03: HSTS Header Validation

- **Type:** Positive (verifies HSTS is correctly configured)
- **Approach:** Use curl to retrieve HTTP response headers and validate the Strict‑Transport‑Security header. HSTS prevents SSL stripping attacks.
- **Steps:**
    1. Execute: `curl -s -D- https://api.example.com | grep -i strict`
    2. Verify `max-age=31536000` and `includeSubDomains` are present.
    3. Test HTTP redirection: `curl -I http://api.example.com`
- **Expected Result:** HSTS header present with correct directives; HTTP requests redirect to HTTPS.
- **Pass Criteria:** Header contains `max-age=31536000; includeSubDomains`; HTTP returns 301/302 to HTTPS.
- **Tools/Commands:**
    ```bash
    curl -s -D- https://api.example.com | grep -i strict
    curl -I http://api.example.com
    ```
- **Simulated Output (Pass):**
    ```
    Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
    HTTP/1.1 301 Moved Permanently
    Location: https://api.example.com/
    ```
- **Logs to be stored:** Curl output; Azure access log entry showing redirect.

### TC‑TLS‑04: AEAD‑Only Cipher Suite Validation

- **Type:** Negative (verifies no non‑AEAD ciphers are advertised)
- **Approach:** Use nmap with ssl‑enum‑ciphers, supplemented with testssl.sh for TLS 1.3 enumeration. Non‑AEAD ciphers (CBC mode) are vulnerable to padding oracle attacks.
- **Steps:**
    1. Execute: `nmap --script ssl-enum-ciphers -p 443 api.example.com`
    2. Execute: `testssl.sh -e api.example.com`
- **Expected Result:** Only AEAD ciphers (GCM, POLY1305) with grades A or B; no CBC, NULL, or weak ciphers.
- **Pass Criteria:** No non‑AEAD cipher suites are advertised.
- **Tools/Commands:**
    ```bash
    nmap --script ssl-enum-ciphers -p 443 api.example.com
    testssl.sh -e api.example.com
    ```
- **Simulated Output (Pass with nmap):**
    ```
    TLSv1.3:
      ciphers:
        TLS_AKE_WITH_AES_128_GCM_SHA256 (0x1301) - A
        TLS_AKE_WITH_AES_256_GCM_SHA384 (0x1302) - A
        TLS_AKE_WITH_CHACHA20_POLY1305_SHA256 (0x1303) - A
    ```
- **Simulated Output (Fail – CBC detected):**
    ```
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 (0xc028) - C
    ```
- **Logs to be stored:** nmap and testssl.sh output; Azure TLS policy configuration.

### TC‑TLS‑05: Certificate Pinning Validation

- **Type:** Combined (verifies pinning exists and tests bypass resistance)
- **Approach:** Attempt to intercept mobile app traffic using Burp Suite with a self‑signed proxy certificate. Then try to bypass using Frida/Objection.
- **Steps:**
    1. Install Burp Suite CA certificate on test device; configure proxy.
    2. Launch app and perform authenticated actions.
    3. Observe Burp Suite for any traffic.
    4. If no traffic, attempt bypass with Objection: `objection -g com.example.app explore -s "android sslpinning disable"`
- **Expected Result:** Without bypass, connection fails (no traffic). With bypass, if pinning is robust, traffic still fails; if weak, traffic appears.
- **Pass Criteria:** Pinning is implemented and cannot be bypassed using standard Frida/Objection scripts.
- **Tools/Commands:**
    - Burp Suite proxy
    - Objection: `pip install objection`
    - Bypass command: `objection -g com.example.app explore -s "android sslpinning disable"`
- **Simulated Output (Pinning active):**
    - Burp Suite: Proxy History empty.
    - App error: `SSLHandshakeException: Trust anchor for certification path not found.`
- **Simulated Output (Bypass fails):**
    - Objection output shows `[+] SSL Pinning Bypassed` but still no traffic in Burp.
- **Logs to be stored:** Burp Suite screenshot; app error logs (logcat/console); Frida/Objection output.

### TC‑TLS‑06: Forward Secrecy Enforcement

- **Type:** Positive (verifies all key exchanges provide forward secrecy)
- **Approach:** Use testssl.sh and nmap to inspect key exchange methods. Forward secrecy ensures that compromise of the server’s long‑term private key does not decrypt past sessions.
- **Steps:**
    1. Execute: `testssl.sh -E api.example.com`
    2. Execute: `nmap --script ssl-enum-ciphers -p 443 api.example.com`
- **Expected Result:** All cipher suites use ephemeral key exchange (ECDHE, DHE). No static RSA key exchange suites.
- **Pass Criteria:** Forward secrecy is enforced for all connections.
- **Tools/Commands:**
    ```bash
    testssl.sh -E api.example.com
    nmap --script ssl-enum-ciphers -p 443 api.example.com
    ```
- **Simulated Output (Pass):**
    ```
    testssl.sh -E output:
    ECDHE-RSA-AES128-GCM-SHA256   ECDH 256   AESGCM   128
    ECDHE-RSA-AES256-GCM-SHA384   ECDH 256   AESGCM   256
    ```
- **Simulated Output (Fail – static key found):**
    ```
    TLS_RSA_WITH_AES_128_GCM_SHA256   RSA   AESGCM   128
    ```
- **Logs to be stored:** testssl.sh and nmap outputs.

## Compliance Check

These tests help evidence compliance with:
- **PCI‑DSS Requirement 8.3:** Strong cryptography for authentication and transmission.
- **NIST SP 800‑52:** TLS implementation guidelines.
- **OWASP ASVS V9:** Communications Security.
- **Azure Security Benchmark NS‑2:** Enforce TLS 1.3 and disable insecure protocols.

## Evidence to Collect

For each test case need to save:
- Terminal outputs (TXT/PDF).
- Azure Application Gateway access/error logs (JSON/TXT).
- Screenshots of Burp Suite and app error messages (PNG).
- Test environment configuration details.
