# Cybersecurity Intern Assessment: Threat Mitigation Validation

## Overview
This repository contains the pre-work requirements for the Cyber Engineering Intern position. It focuses on the verification of security controls for a platform on Azure, specifically targeting **Cryptography (TLS)** and **Data Protection (Backup Security)**.

## Project Structure
```text
/testcase
  ├── T007_test_spec.md       # TLS 1.3 Enforcement & HSTS validation
  ├── T009_test_spec.md       # Backup Security & Immutability validation
  └── tls1_2_negative_test.py            # Automated script to verify TLS 1.2 rejection
README.md                     
```

## How to Run the Automated Test
The included Python script automates **TC-TLS-01** by attempting a strict TLS 1.2 handshake.

### Execution
To test if a server correctly rejects legacy TLS 1.2 connections:
```bash
python testcase/tls1_2_negative_test.py <hostname>
```

### Understanding Results
* **PASS:** The server rejected the TLS 1.2 handshake (Mitigation is working).
* **FAIL:** The server accepted the connection (Legacy protocol still active).
* *Note: Many public websites (e.g., google.com) will FAIL this test because they maintain backward compatibility for older browsers. In a hardened Azure environment, a PASS is expected.*

## Technical Methodology
- **Test Design:** Each test case includes positive and negative scenarios to ensure mitigations are not just present, but functional.
- **Verification:** Used a combination of manual CLI commands (Azure CLI, OpenSSL) and automated scripting.

---
**Submitted by:** Kirtana S