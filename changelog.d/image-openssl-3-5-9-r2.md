### Security

- **The server image ships OpenSSL 3.5.9-r2.** It takes `libcrypto3` and `libssl3` from Alpine edge, as it already does for git, because Alpine 3.24 does not have the fix yet for CVE-2026-107493 (use-after-free in `PEM_X509_INFO_read_bio_ex()`) and CVE-2026-124709 (unbounded memory retention for rejected QUIC streams), both rated high.
