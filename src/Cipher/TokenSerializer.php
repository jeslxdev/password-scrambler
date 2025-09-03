<?php
namespace JeslxDev\PasswordScrambler\Cipher;

class TokenSerializer
{
    public static function encode(array $data): string
    {
        // use json for portability then base64url
        $raw = json_encode($data);
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    public static function decode(string $token): array
    {
        $pad = strlen($token) % 4;
        if ($pad) $token .= str_repeat('=', 4 - $pad);
        $json = base64_decode(strtr($token, '-_', '+/'));
        if ($json === false) throw new \InvalidArgumentException('Invalid token encoding');
        $arr = json_decode($json, true);
        if (!is_array($arr)) throw new \InvalidArgumentException('Invalid token payload');
        return $arr;
    }
}
