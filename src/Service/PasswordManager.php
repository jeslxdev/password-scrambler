<?php
declare(strict_types=1);

namespace JeslxDev\PasswordScrambler\Service;

use JeslxDev\PasswordScrambler\Cipher\PasswordCipher;
use JeslxDev\PasswordScrambler\Hash\PasswordHasher;
use JeslxDev\PasswordScrambler\Storage\PasswordRepositoryInterface;
use JeslxDev\PasswordScrambler\Model\UserPassword;
use RuntimeException;

final class PasswordManager
{
    public function __construct(
        private readonly PasswordCipher $cipher,
        private readonly PasswordHasher $hasher,
        private readonly PasswordRepositoryInterface $repository
    ) {}

    public function store(string $userId, string $plainPassword): UserPassword
    {
        $scrambled = $this->cipher->encrypt($plainPassword);
        $hash = $this->hasher->hash($plainPassword);

        $this->repository->save($userId, $scrambled, $hash);

        $stored = $this->repository->getByUserId($userId);
        if ($stored === null) {
            throw new RuntimeException('Failed to store password.');
        }
        return $stored;
    }

    public function verify(string $userId, string $plainPassword): bool
    {
        $stored = $this->repository->getByUserId($userId);
        if ($stored === null) {
            return false;
        }

        // the hash is the source of truth once it exists
        if ($stored->passwordHash !== null) {
            if (!$this->hasher->verify($plainPassword, $stored->passwordHash)) {
                return false;
            }
            if ($this->hasher->needsRehash($stored->passwordHash)) {
                $this->repository->save($userId, $stored->scrambledToken, $this->hasher->hash($plainPassword));
            }
            return true;
        }

        // no hash yet: check the reversible token and create the hash from it
        try {
            $decrypted = $this->cipher->decrypt($stored->scrambledToken);
        } catch (\Throwable $e) {
            return false;
        }

        if (!hash_equals($decrypted, $plainPassword)) {
            return false;
        }

        $newHash = $this->hasher->hash($plainPassword);
        $this->repository->save($userId, $stored->scrambledToken, $newHash);

        return true;
    }

    public function remove(string $userId): void
    {
        $this->repository->delete($userId);
    }
}
