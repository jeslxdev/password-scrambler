# jeslxdev/password-scrambler

Lib for PHP 8.4 that provides:
- Reversible, time-bound password "scrambling" (Base64 -> deterministic shuffle -> AEAD XChaCha20-Poly1305)
- Non-reversible and recommended Argon2id hasher for persistent storage
- Key rotation TTL and grace window
- Token format (versioned, compact, base64url)

See `examples/` and `src/` for usage and implementation.

## Quick example

```php
use JeslxDev\\PasswordScrambler\\KeyStore\\InMemoryKeyStore;
use JeslxDev\\PasswordScrambler\\KeyStore\\KeyDescriptor;
use JeslxDev\\PasswordScrambler\\Cipher\\CipherConfig;
use JeslxDev\\PasswordScrambler\\Cipher\\PasswordCipher;

$k = sodium_crypto_secretbox_keygen();
$kid = substr(bin2hex(sodium_crypto_generichash($k, '', 16)), 0, 8);
$desc = new KeyDescriptor($kid, base64_encode($k), time(), 86400);
$store = new InMemoryKeyStore([$desc]);
$cfg = new CipherConfig();
$c = new PasswordCipher($store, $cfg);
$token = $c->encrypt('my-secret');
$plain = $c->decrypt($token);
```

License: MIT

## Security / files that must not be committed

Keep any secret material out of version control. Typical files to exclude from your repository (and to add to the deploy environment or a secure secret store) include:

- `keys.json`, `keys/*.json` or any file produced by `bin/generate-key.php` that contains master keys.
- The `vendor/` directory (install dependencies via Composer on CI/deploy).
- Runtime configuration with secrets (for example `config/*.local.php`, `.env` files containing keys or secrets).
- OS/IDE/editor files: `.vscode/`, `.idea/`, `*.suo`, `*.swp`

Add a `.gitignore` like the one below to the project root (already included):

```
# Composer
vendor/
composer.lock

# Key material
keys.json
keys/

# local config
.env
*.local.php

# OS / Editor
.DS_Store
.vscode/
.idea/

# PHPStorm
/.idea

# Logs and tmp
logs/
tmp/
```

## Key management

This project expects keys to be managed out-of-band from the repository. A safe workflow:

1. Keep your master keys in a secure location (HSM, secret manager, or a file with restricted permissions).
2. Do not commit real key files. Use the provided `keys/example.keys.json` as a template only.
3. You can generate a key locally using the helper script `bin/generate-key.php` which will write a descriptor to `keys/` by default. Make sure `keys/` is ignored by git (it is in `.gitignore`).

Example `keys/example.keys.json` contains a template `KeyDescriptor` object. Replace `BASE64_MASTER_KEY_PLACEHOLDER` with a real base64-encoded master key and ensure the file permissions are restrictive (chmod 600 on UNIX-like systems).

When deploying, prefer a secret manager or environment-specific provisioning rather than bundling keys with code.

