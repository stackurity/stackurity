### Fixed

- Email notifications work with SMTP servers that do not offer AUTH PLAIN, such as Microsoft Exchange Online High Volume Email (`smtp.hve.mx.microsoft`), which failed with "504 5.7.4 Unrecognized authentication type". Stackurity now uses AUTH LOGIN when the server offers it but not PLAIN, and when the server offers neither, the error names the mechanisms it does offer. As with PLAIN, the credentials go only over TLS or to localhost. (#773)
