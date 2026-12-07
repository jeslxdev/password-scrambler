<?php
// Usage: php generate-key.php [path/to/keys.json]   (default: ./keys.json)
if (PHP_SAPI !== 'cli') exit('cli only');

// autoload of this repository, or of the project that installed it as a dependency
foreach ([__DIR__ . '/../vendor/autoload.php', __DIR__ . '/../../../autoload.php'] as $autoload) {
    if (is_file($autoload)) {
        require $autoload;
        break;
    }
}

use JeslxDev\PasswordScrambler\KeyStore\FileKeyStore;
use JeslxDev\PasswordScrambler\KeyStore\KeyDescriptor;

$path = $argv[1] ?? getcwd() . DIRECTORY_SEPARATOR . 'keys.json';
$store = new FileKeyStore($path);
$k = sodium_crypto_secretbox_keygen();
$kid = substr(bin2hex(sodium_crypto_generichash($k, '', 16)), 0, 8);
$desc = new KeyDescriptor($kid, base64_encode($k), time(), 86400);
$store->addKey($desc);
sodium_memzero($k);

echo "Key generated: $kid\nSaved to: $path\n";
