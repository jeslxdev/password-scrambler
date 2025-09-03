<?php
namespace JeslxDev\PasswordScrambler\Cipher;

use JeslxDev\PasswordScrambler\KeyStore\KeyStore;
use JeslxDev\PasswordScrambler\Exceptions\DecryptionFailed;
use JeslxDev\PasswordScrambler\Exceptions\ExpiredKey;
use JeslxDev\PasswordScrambler\Exceptions\InvalidToken;
use JeslxDev\PasswordScrambler\Exceptions\UnsupportedVersion;

class PasswordCipher
{
    private KeyStore $keyStore;
    private CipherConfig $config;

    public function __construct(KeyStore $keyStore, CipherConfig $config)
    {
        if (!extension_loaded('sodium')) {
            throw new \RuntimeException('ext-sodium required');
        }
        $this->keyStore = $keyStore;
        $this->config = $config;
    }

    /**
     * Encrypt (scramble) a plain password and return a compact URL-safe token.
     */
    public function encrypt(string $plainPassword): string
    {
        $b64 = base64_encode($plainPassword);
        $active = $this->keyStore->getActiveKey();
        $ts = time();
        $salt = random_bytes(16);

        // derive time-window and subkey material using HKDF (SHA-256)
        $tsWindow = intdiv($ts, $this->config->ttlSeconds) * $this->config->ttlSeconds;
        $ikm = base64_decode($active->k_master, true);
        if ($ikm === false) {
            throw new \RuntimeException('invalid master key encoding');
        }

        $infoTime = 'pwd-scrambler:time|' . $active->kid . '|' . $this->config->version . '|' . $tsWindow;
        $k_time = hash_hkdf('sha256', $ikm, 64, $infoTime, $salt);

        // derive separate keys for AEAD and shuffle
        $k_enc = hash_hkdf('sha256', $k_time, SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES, 'enc', null);
        $k_shuf = hash_hkdf('sha256', $k_time, 32, 'shuf', null);

        // deterministic shuffle of the base64 string
        $shuffled = ShufflePermutation::permute($b64, $k_shuf, $salt, $this->config->shuffleRounds);

        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $aad = pack('C', $this->config->version) . $active->kid . pack('J', $ts) . $salt . (string)$this->config->associatedData;

        $ct = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($shuffled, $aad, $nonce, $k_enc);

        $payload = [
            'v' => $this->config->version,
            'kid' => $active->kid,
            'ts' => $ts,
            'nonce' => rtrim(strtr(base64_encode($nonce), '+/', '-_'), '='),
            'salt' => rtrim(strtr(base64_encode($salt), '+/', '-_'), '='),
            'ct' => rtrim(strtr(base64_encode($ct), '+/', '-_'), '=')
        ];

        // zero sensitive buffers where possible
        sodium_memzero($k_time);
        sodium_memzero($k_enc);
        sodium_memzero($k_shuf);

        return TokenSerializer::encode($payload);
    }

    /**
     * Decrypt token and return original plain password.
     * Throws domain exceptions on failure.
     */
    public function decrypt(string $token): string
    {
        try {
            $p = TokenSerializer::decode($token);
        } catch (\Throwable $e) {
            throw new InvalidToken('invalid token');
        }

        if (!isset($p['v']) || !isset($p['kid']) || !isset($p['ts']) || !isset($p['nonce']) || !isset($p['salt']) || !isset($p['ct'])) {
            throw new InvalidToken('invalid token payload');
        }

        $version = (int)$p['v'];
        if ($version !== $this->config->version) {
            throw new UnsupportedVersion('unsupported token version');
        }

        $kid = $p['kid'];
        $desc = $this->keyStore->getKeyById($kid);
        if (!$desc) {
            throw new InvalidToken('unknown kid');
        }

        $ts = (int)$p['ts'];
        $now = time();
        if ($ts + $desc->ttlSeconds + $this->config->graceSeconds < $now) {
            throw new ExpiredKey('token expired');
        }

        $nonce = base64_decode(strtr($p['nonce'], '-_', '+/'), true);
        $salt = base64_decode(strtr($p['salt'], '-_', '+/'), true);
        $ct = base64_decode(strtr($p['ct'], '-_', '+/'), true);

        if ($nonce === false || $salt === false || $ct === false) {
            throw new InvalidToken('invalid encoding');
        }

        $ikm = base64_decode($desc->k_master, true);
        if ($ikm === false) throw new InvalidToken('invalid key material');

        $infoTime = 'pwd-scrambler:time|' . $kid . '|' . $this->config->version . '|' . (int)(intdiv($ts, $this->config->ttlSeconds) * $this->config->ttlSeconds);
        $k_time = hash_hkdf('sha256', $ikm, 64, $infoTime, $salt);
        $k_enc = hash_hkdf('sha256', $k_time, SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES, 'enc', null);
        $k_shuf = hash_hkdf('sha256', $k_time, 32, 'shuf', null);

        $aad = pack('C', $this->config->version) . $kid . pack('J', $ts) . $salt . (string)$this->config->associatedData;

        $decrypted = @sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ct, $aad, $nonce, $k_enc);
        if ($decrypted === false) {
            // do not reveal details
            throw new DecryptionFailed('decryption failed');
        }

        $b64 = ShufflePermutation::inversePermute($decrypted, $k_shuf, $salt, $this->config->shuffleRounds);
        $plain = base64_decode($b64, true);
        if ($plain === false) {
            throw new DecryptionFailed('invalid payload');
        }

        sodium_memzero($k_time);
        sodium_memzero($k_enc);
        sodium_memzero($k_shuf);

        return $plain;
    }
}
