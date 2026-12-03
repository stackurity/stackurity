### Security

- **The server image ships OpenSSL 3.5.10.** `libcrypto3` and `libssl3` are now at least 3.5.10-r0, OpenSSL's release of 1 December 2026, from Alpine 3.24 itself rather than edge. It fixes CVE-2026-84786 (NULL dereference in DANE clients), CVE-2026-107494 (QUIC), CVE-2026-121482 (CPU use on crafted CMS/PKCS#7 CRLs), which the image scan rates high, and CVE-2026-120666 (AES-SIV ignores additional data passed after the plaintext). OpenSSL's other 1 December advisories affect only the 4.0 and 4.1 lines.
