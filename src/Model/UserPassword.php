<?php
declare(strict_types=1);

namespace JeslxDev\PasswordScrambler\Model;

final class UserPassword
{
    public function __construct(
        public readonly string $userId,
        public readonly string $scrambledToken,
        public readonly ?string $passwordHash,
        public readonly \DateTimeImmutable $createdAt,
        public readonly ?\DateTimeImmutable $updatedAt = null
    ) {}
}
