<?php
require __DIR__ . '/../vendor/autoload.php';

use JeslxDev\PasswordScrambler\KeyStore\FileKeyStore;
use JeslxDev\PasswordScrambler\KeyStore\KeyDescriptor;

if (PHP_SAPI !== 'cli') exit('cli only');
$path = __DIR__ . '/../keys.json';
$store = new FileKeyStore($path);
$k = sodium_crypto_secretbox_keygen();
$kid = substr(bin2hex(sodium_crypto_generichash($k, '', 16)), 0, 8);
$desc = new KeyDescriptor($kid, base64_encode($k), time(), 86400);
$store->addKey($desc);

echo "Key generated: $kid\nSaved to: $path\n";
