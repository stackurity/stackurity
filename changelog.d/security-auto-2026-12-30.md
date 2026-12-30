### Security

- **The server image requires musl 1.2.6-r6.** `musl` and `musl-utils` must now be 1.2.6-r6 or later (from Alpine edge; Alpine 3.24 has 1.2.6-r5), which fixes [CVE-2026-107891](https://osv.dev/vulnerability/CVE-2026-107891) (high: integer overflows in `regcomp` with an untrusted regular expression). An image build that would ship an older musl now fails. The image goes back to Alpine 3.24's own package once it has the fix.
