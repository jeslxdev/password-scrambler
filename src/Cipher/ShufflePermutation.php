<?php
namespace JeslxDev\PasswordScrambler\Cipher;

class ShufflePermutation
{
    /** Generates a deterministic permutation of indices using a stream keyed by $key and salt.
     *  The permutation is bijective and reversible.
     */
    public static function permute(string $input, string $key, string $salt, int $rounds = 1): string
    {
        $len = strlen($input);
        if ($len <= 1) return $input;
        $indices = range(0, $len - 1);
        // derive a stream key and nonce
        $hk = sodium_crypto_generichash("shuffle" . $salt . $key, '', 32);
        $nonce = substr(sodium_crypto_generichash("nonce" . $salt . $key, '', 24), 0, 24);
        for ($r = 0; $r < $rounds; $r++) {
            // generate at least len*4 bytes using XChaCha20 stream
            $stream = sodium_crypto_stream_xchacha20(4 * $len, $nonce, $hk);
            for ($i = $len - 1; $i > 0; $i--) {
                $b = ord($stream[$i % strlen($stream)]) | 0;
                $j = $b % ($i + 1);
                // swap
                [$indices[$i], $indices[$j]] = [$indices[$j], $indices[$i]];
            }
            // update nonce to change stream between rounds
            sodium_increment($nonce);
        }
        // apply permutation
        $out = array_fill(0, $len, '\0');
        for ($i = 0; $i < $len; $i++) {
            $out[$i] = $input[$indices[$i]];
        }
        return implode('', $out);
    }

    public static function inversePermute(string $input, string $key, string $salt, int $rounds = 1): string
    {
        $len = strlen($input);
        if ($len <= 1) return $input;
        $indices = range(0, $len - 1);
        $hk = sodium_crypto_generichash("shuffle" . $salt . $key, '', 32);
        $nonce = substr(sodium_crypto_generichash("nonce" . $salt . $key, '', 24), 0, 24);
        for ($r = 0; $r < $rounds; $r++) {
            $stream = sodium_crypto_stream_xchacha20(4 * $len, $nonce, $hk);
            for ($i = $len - 1; $i > 0; $i--) {
                $b = ord($stream[$i % strlen($stream)]) | 0;
                $j = $b % ($i + 1);
                [$indices[$i], $indices[$j]] = [$indices[$j], $indices[$i]];
            }
            sodium_increment($nonce);
        }
        // indices now represent the permutation applied in permute(); we need inverse
        $inverse = array_fill(0, $len, 0);
        for ($i = 0; $i < $len; $i++) {
            $inverse[$indices[$i]] = $i;
        }
        $out = array_fill(0, $len, '\0');
        for ($i = 0; $i < $len; $i++) {
            $out[$i] = $input[$inverse[$i]];
        }
        return implode('', $out);
    }
}
