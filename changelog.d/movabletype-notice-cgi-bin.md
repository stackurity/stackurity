### Fixed

- **The Movable Type threat notice no longer says installs in `/usr/lib/cgi-bin` are not read.** Since 0.20.79 the agent finds Movable Type in `/usr/lib/cgi-bin` and `/usr/local/apache2/cgi-bin` and matches its release, but the notice (CVE-2026-125615, CVE-2026-139968, CVE-2026-144980) still told customers those installs were not checked. Its server and container image coverage text now names both directories (revision 3).
