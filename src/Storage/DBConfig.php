<?php
declare(strict_types=1);

namespace JeslxDev\PasswordScrambler\Storage;

final class DBConfig
{
    public function __construct(
        public readonly string $dsn,
        public readonly ?string $username = null,
        public readonly ?string $password = null,
        public readonly array $options = []
    ) {}
}
