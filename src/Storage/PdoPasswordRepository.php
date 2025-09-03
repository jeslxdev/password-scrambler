<?php
declare(strict_types=1);

namespace JeslxDev\PasswordScrambler\Storage;

use PDO;
use JeslxDev\PasswordScrambler\Model\UserPassword;
use RuntimeException;

final class PdoPasswordRepository implements PasswordRepositoryInterface
{
    public function __construct(private readonly PDO $pdo, private readonly string $table = 'user_passwords') {}

    public function save(string $userId, string $scrambledToken, ?string $argonHash = null): void
    {
        $driver = $this->pdo->getAttribute(PDO::ATTR_DRIVER_NAME);

        if ($driver === 'sqlite') {
            $sql = sprintf(
                'INSERT INTO %s (user_id, scrambled_token, password_hash, created_at, updated_at) VALUES (:uid, :token, :hash, :now, :now)
                ON CONFLICT(user_id) DO UPDATE SET scrambled_token = :token, password_hash = :hash, updated_at = :now',
                $this->table
            );
        } else {
            // Assume MySQL-compatible
            $sql = sprintf(
                'INSERT INTO %s (user_id, scrambled_token, password_hash, created_at, updated_at) VALUES (:uid, :token, :hash, :now, :now)
                ON DUPLICATE KEY UPDATE scrambled_token = VALUES(scrambled_token), password_hash = VALUES(password_hash), updated_at = :now',
                $this->table
            );
        }

        $stmt = $this->pdo->prepare($sql);
        $now = (new \DateTimeImmutable())->format('Y-m-d H:i:s');
        $stmt->execute([
            ':uid' => $userId,
            ':token' => $scrambledToken,
            ':hash' => $argonHash,
            ':now' => $now,
        ]);
    }

    public function getByUserId(string $userId): ?UserPassword
    {
        $sql = sprintf('SELECT user_id, scrambled_token, password_hash, created_at, updated_at FROM %s WHERE user_id = :uid LIMIT 1', $this->table);
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute([':uid' => $userId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$row) return null;

        return new UserPassword(
            $row['user_id'],
            $row['scrambled_token'],
            $row['password_hash'] ?? null,
            new \DateTimeImmutable($row['created_at']),
            $row['updated_at'] ? new \DateTimeImmutable($row['updated_at']) : null
        );
    }

    public function delete(string $userId): void
    {
        $sql = sprintf('DELETE FROM %s WHERE user_id = :uid', $this->table);
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute([':uid' => $userId]);
    }
}
