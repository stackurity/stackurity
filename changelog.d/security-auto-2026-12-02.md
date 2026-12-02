### Security

- **The server image ships BusyBox 1.38.0-r9.** `busybox`, `busybox-binsh` and `ssl_client` now come from Alpine edge at 1.38.0-r9 or later (was 1.37.0-r32 from Alpine 3.24), fixing [CVE-2026-140044](https://osv.dev/vulnerability/CVE-2026-140044) (high). Alpine 3.24 has no fixed BusyBox yet; the image goes back to 3.24's own package once it does.
