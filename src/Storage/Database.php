<?php
declare(strict_types=1);

namespace JeslxDev\PasswordScrambler\Storage;

use PDO;
use PDOException;
use RuntimeException;

final class Database
{
    private ?PDO $pdo = null;

    public function __construct(private readonly DBConfig $config) {}

    public function pdo(): PDO
    {
        if ($this->pdo !== null) return $this->pdo;

        try {
            $this->pdo = new PDO($this->config->dsn, $this->config->username, $this->config->password, $this->config->options);
            $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
            return $this->pdo;
        } catch (PDOException $e) {
            throw new RuntimeException('Database connection failed: ' . $e->getMessage(), 0, $e);
        }
    }
}
