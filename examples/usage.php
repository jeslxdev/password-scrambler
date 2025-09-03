<?php
require __DIR__ . '/../vendor/autoload.php';

use JeslxDev\PasswordScrambler\KeyStore\InMemoryKeyStore;
use JeslxDev\PasswordScrambler\KeyStore\KeyDescriptor;
use JeslxDev\PasswordScrambler\Cipher\CipherConfig;
use JeslxDev\PasswordScrambler\Cipher\PasswordCipher;
use JeslxDev\PasswordScrambler\Hash\PasswordHasher;

// prepare keystore
$k = sodium_crypto_secretbox_keygen();
$kid = substr(bin2hex(sodium_crypto_generichash($k, '', 16)), 0, 8);
$desc = new KeyDescriptor($kid, base64_encode($k), time(), 86400);
$store = new InMemoryKeyStore([
    $desc
]);

$cfg = new CipherConfig();
$cipher = new PasswordCipher($store, $cfg);
$token = $cipher->encrypt('MinhaSenhaForte!');
echo "Token: $token\n";
$plain = $cipher->decrypt($token);
echo "Recovered: $plain\n";

$hasher = new PasswordHasher();
$hash = $hasher->hash('MinhaSenhaForte!');
echo "Argon2id: $hash\n";

