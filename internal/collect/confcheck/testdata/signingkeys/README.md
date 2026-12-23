Public OpenPGP keys used by signingkeys_test.go.

- `redis-old-5F4349D6BF53AA0C.*`: Redis's old packages.redis.io signing key, fingerprint
  54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C, which Redis revoked as compromised on 16 December 2026.
  Downloaded from keyserver.ubuntu.com (packages.redis.io/gpg no longer serves it).
- `redis-deb-1DAFBC586C45B649.*`: its replacement for APT, fingerprint
  7D18B3118601AE8E7164060C1DAFBC586C45B649, from https://packages.redis.io/keys/deb.

`.asc` is the armoured download, `.gpg` the same key after `gpg --dearmor`.
