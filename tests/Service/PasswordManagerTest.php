<?php
declare(strict_types=1);

use JeslxDev\PasswordScrambler\Cipher\CipherConfig;
use JeslxDev\PasswordScrambler\Cipher\PasswordCipher;
use JeslxDev\PasswordScrambler\Hash\PasswordHasher;
use JeslxDev\PasswordScrambler\KeyStore\InMemoryKeyStore;
use JeslxDev\PasswordScrambler\KeyStore\KeyDescriptor;
use JeslxDev\PasswordScrambler\Model\UserPassword;
use JeslxDev\PasswordScrambler\Service\PasswordManager;
use JeslxDev\PasswordScrambler\Storage\PasswordRepositoryInterface;
use PHPUnit\Framework\TestCase;

final class PasswordManagerTest extends TestCase
{
    /** @var array<string,UserPassword> */
    private array $rows = [];
    private int $saves = 0;

    private function repository(): PasswordRepositoryInterface
    {
        return new class($this) implements PasswordRepositoryInterface {
            public function __construct(private PasswordManagerTest $test) {}
            public function save(string $userId, string $scrambledToken, ?string $argonHash = null): void
            {
                $this->test->saved(new UserPassword($userId, $scrambledToken, $argonHash, new DateTimeImmutable()));
            }
            public function getByUserId(string $userId): ?UserPassword
            {
                return $this->test->row($userId);
            }
            public function delete(string $userId): void
            {
            }
        };
    }

    public function saved(UserPassword $row): void
    {
        $this->rows[$row->userId] = $row;
        $this->saves++;
    }

    public function row(string $userId): ?UserPassword
    {
        return $this->rows[$userId] ?? null;
    }

    private function manager(PasswordHasher $hasher): PasswordManager
    {
        $store = new InMemoryKeyStore([new KeyDescriptor('k1', base64_encode(str_repeat('k', 32)), time(), 86400)]);

        return new PasswordManager(new PasswordCipher($store, new CipherConfig()), $hasher, $this->repository());
    }

    private function fastHasher(int $timeCost = 1): PasswordHasher
    {
        return new PasswordHasher(['memory_cost' => 1024, 'time_cost' => $timeCost, 'threads' => 1]);
    }

    public function testWrongPasswordDoesNotWrite(): void
    {
        $manager = $this->manager($this->fastHasher());
        $manager->store('u1', 'right');
        $saves = $this->saves;

        $this->assertFalse($manager->verify('u1', 'wrong'));
        $this->assertSame($saves, $this->saves);
    }

    public function testCorrectPasswordWithCurrentHashDoesNotWrite(): void
    {
        $manager = $this->manager($this->fastHasher());
        $manager->store('u1', 'right');
        $saves = $this->saves;

        $this->assertTrue($manager->verify('u1', 'right'));
        $this->assertSame($saves, $this->saves);
    }

    public function testOutdatedHashIsRehashed(): void
    {
        $this->manager($this->fastHasher(1))->store('u1', 'right');
        $old = $this->rows['u1']->passwordHash;

        $this->assertTrue($this->manager($this->fastHasher(2))->verify('u1', 'right'));
        $this->assertNotSame($old, $this->rows['u1']->passwordHash);
        $this->assertStringContainsString('t=2', (string) $this->rows['u1']->passwordHash);
    }

    public function testMissingHashIsCreatedFromTheToken(): void
    {
        $manager = $this->manager($this->fastHasher());
        $manager->store('u1', 'right');
        $this->rows['u1'] = new UserPassword('u1', $this->rows['u1']->scrambledToken, null, new DateTimeImmutable());

        $this->assertTrue($manager->verify('u1', 'right'));
        $this->assertNotNull($this->rows['u1']->passwordHash);
    }
}
