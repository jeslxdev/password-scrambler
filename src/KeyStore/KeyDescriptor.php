<?php
namespace JeslxDev\PasswordScrambler\KeyStore;

class KeyDescriptor
{
    public string $kid; // short id
    public string $k_master; // raw binary, base64
    public int $createdAt;
    public int $ttlSeconds;

    public function __construct(string $kid, string $k_master, int $createdAt, int $ttlSeconds)
    {
        $this->kid = $kid;
        $this->k_master = $k_master;
        $this->createdAt = $createdAt;
        $this->ttlSeconds = $ttlSeconds;
    }
}
