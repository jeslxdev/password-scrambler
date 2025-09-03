<?php
declare(strict_types=1);

// Simple migration script to create the `user_passwords` table.
// Usage (CLI): php bin/migrate.php
// It reads env vars: DB_DSN, DB_USER, DB_PASS. If absent, default to SQLite in-memory for quick tests.

$dsn = getenv('DB_DSN') ?: 'sqlite::memory:';
$user = getenv('DB_USER') ?: null;
$pass = getenv('DB_PASS') ?: null;

try {
    $pdo = new PDO($dsn, $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $driver = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);

    if ($driver === 'sqlite') {
        $sql = <<<'SQL'
CREATE TABLE IF NOT EXISTS user_passwords (
  user_id TEXT PRIMARY KEY,
  scrambled_token TEXT NOT NULL,
  password_hash TEXT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NULL
);
SQL;
    } else {
        // MySQL compatible
        $sql = <<<'SQL'
CREATE TABLE IF NOT EXISTS user_passwords (
  user_id VARCHAR(191) NOT NULL,
  scrambled_token TEXT NOT NULL,
  password_hash TEXT NULL,
  created_at DATETIME NOT NULL,
  updated_at DATETIME NULL,
  PRIMARY KEY (user_id)
);
SQL;
    }

    $pdo->exec($sql);
    echo "Migration applied for driver: $driver\n";
} catch (Throwable $e) {
    echo "Migration failed: " . $e->getMessage() . "\n";
    exit(1);
}
