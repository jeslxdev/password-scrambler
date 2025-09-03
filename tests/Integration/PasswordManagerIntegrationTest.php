<?php
declare(strict_types=1);

namespace JeslxDev\PasswordScrambler\Tests\Integration;

use JeslxDev\PasswordScrambler\Storage\DBConfig;
use PDO;
use JeslxDev\PasswordScrambler\Storage\Database;
use JeslxDev\PasswordScrambler\Storage\RepositoryFactory;
use JeslxDev\PasswordScrambler\KeyStore\InMemoryKeyStore;
use JeslxDev\PasswordScrambler\Service\PasswordManagerFactory;
use PHPUnit\Framework\TestCase;

final class PasswordManagerIntegrationTest extends TestCase
{
    public function test_store_and_verify_and_remove(): void
    {
        if (!in_array('sqlite', PDO::getAvailableDrivers(), true)) {
            $this->markTestSkipped('PDO sqlite driver not available in this environment.');
        }
        $dbConfig = new DBConfig('sqlite::memory:');
        $db = new Database($dbConfig);
        // run migration
        $pdo = $db->pdo();
        $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS user_passwords (
  user_id TEXT PRIMARY KEY,
  scrambled_token TEXT NOT NULL,
  password_hash TEXT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NULL
);
SQL
        );

        // minimal key store with single key
        $ks = new InMemoryKeyStore([ /* the library's KeyDescriptor requires base64 key */ ]);

        // create a simple key for the test
        $master = random_bytes(32);
    $kd = new \JeslxDev\PasswordScrambler\KeyStore\KeyDescriptor(bin2hex(random_bytes(8)), base64_encode($master), (int) (new \DateTimeImmutable())->getTimestamp(), 86400);
        $ks = new InMemoryKeyStore([$kd]);

        $pm = PasswordManagerFactory::createFromDbAndKeyStore($db, $ks);

        $userId = 'user-1';
        $password = 's3cr3t!';

        $stored = $pm->store($userId, $password);
        $this->assertSame($userId, $stored->userId);

        $this->assertTrue($pm->verify($userId, $password));

        $pm->remove($userId);
        $this->assertFalse($pm->verify($userId, $password));
    }
}
