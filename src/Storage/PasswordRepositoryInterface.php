<?php
declare(strict_types=1);

namespace JeslxDev\PasswordScrambler\Storage;

use JeslxDev\PasswordScrambler\Model\UserPassword;

interface PasswordRepositoryInterface
{
    public function save(string $userId, string $scrambledToken, ?string $argonHash = null): void;

    public function getByUserId(string $userId): ?UserPassword;

    public function delete(string $userId): void;
}
