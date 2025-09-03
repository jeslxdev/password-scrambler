<?php
namespace JeslxDev\PasswordScrambler\Cipher;

class CipherConfig
{
    public int $ttlSeconds;
    public int $graceSeconds;
    public int $shuffleRounds;
    public int $version;
    public ?string $associatedData;

    public function __construct(int $ttlSeconds = 86400, int $graceSeconds = 86400, int $shuffleRounds = 2, int $version = 1, ?string $associatedData = null)
    {
        $this->ttlSeconds = $ttlSeconds;
        $this->graceSeconds = $graceSeconds;
        $this->shuffleRounds = max(1, $shuffleRounds);
        $this->version = $version;
        $this->associatedData = $associatedData;
    }
}
