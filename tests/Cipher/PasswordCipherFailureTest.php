<?php
use JeslxDev\PasswordScrambler\Cipher\CipherConfig;
use JeslxDev\PasswordScrambler\Cipher\PasswordCipher;
use JeslxDev\PasswordScrambler\Cipher\TokenSerializer;
use JeslxDev\PasswordScrambler\Exceptions\DecryptionFailed;
use JeslxDev\PasswordScrambler\Exceptions\ExpiredKey;
use JeslxDev\PasswordScrambler\Exceptions\InvalidToken;
use JeslxDev\PasswordScrambler\KeyStore\InMemoryKeyStore;
use JeslxDev\PasswordScrambler\KeyStore\KeyDescriptor;
use PHPUnit\Framework\TestCase;

class PasswordCipherFailureTest extends TestCase
{
    private function cipher(string $kid = 'k1', ?string $key = null, string $ad = ''): PasswordCipher
    {
        $key ??= base64_encode(str_repeat('k', 32));
        $store = new InMemoryKeyStore([new KeyDescriptor($kid, $key, time(), 86400)]);

        return new PasswordCipher($store, new CipherConfig(associatedData: $ad));
    }

    public function testTamperedCiphertextIsRejected(): void
    {
        $payload = TokenSerializer::decode($this->cipher()->encrypt('senha123'));
        $payload['ct'][0] = $payload['ct'][0] === 'A' ? 'B' : 'A';

        $this->expectException(DecryptionFailed::class);
        $this->cipher()->decrypt(TokenSerializer::encode($payload));
    }

    public function testWrongMasterKeyIsRejected(): void
    {
        $token = $this->cipher()->encrypt('senha123');

        $this->expectException(DecryptionFailed::class);
        $this->cipher('k1', base64_encode(str_repeat('x', 32)))->decrypt($token);
    }

    public function testOtherAssociatedDataIsRejected(): void
    {
        $token = $this->cipher('k1', null, 'tenant-a')->encrypt('senha123');

        $this->expectException(DecryptionFailed::class);
        $this->cipher('k1', null, 'tenant-b')->decrypt($token);
    }

    public function testUnknownKeyIdIsRejected(): void
    {
        $token = $this->cipher('k1')->encrypt('senha123');

        $this->expectException(InvalidToken::class);
        $this->cipher('k2')->decrypt($token);
    }

    public function testExpiredTokenIsRejected(): void
    {
        $payload = TokenSerializer::decode($this->cipher()->encrypt('senha123'));
        $payload['ts'] -= 3 * 86400;

        $this->expectException(ExpiredKey::class);
        $this->cipher()->decrypt(TokenSerializer::encode($payload));
    }

    public function testGarbageTokenIsRejected(): void
    {
        $this->expectException(InvalidToken::class);
        $this->cipher()->decrypt('not-a-token');
    }
}
