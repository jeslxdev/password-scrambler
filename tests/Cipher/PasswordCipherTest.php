<?php
use PHPUnit\Framework\TestCase;
use JeslxDev\PasswordScrambler\KeyStore\InMemoryKeyStore;
use JeslxDev\PasswordScrambler\KeyStore\KeyDescriptor;
use JeslxDev\PasswordScrambler\Cipher\CipherConfig;
use JeslxDev\PasswordScrambler\Cipher\PasswordCipher;

class PasswordCipherTest extends TestCase
{
    public function testRoundtrip()
    {
        $k = sodium_crypto_secretbox_keygen();
    $kid = substr(bin2hex(sodium_crypto_generichash($k, '', 16)), 0, 8);
        $desc = new KeyDescriptor($kid, base64_encode($k), time(), 86400);
        $store = new InMemoryKeyStore([
            $desc
        ]);
        $cfg = new CipherConfig();
        $c = new PasswordCipher($store, $cfg);
        $token = $c->encrypt('senha123');
        $this->assertIsString($token);
        $out = $c->decrypt($token);
        $this->assertEquals('senha123', $out);
    }
}
