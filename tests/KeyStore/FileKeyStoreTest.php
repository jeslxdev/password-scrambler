<?php
declare(strict_types=1);

use JeslxDev\PasswordScrambler\KeyStore\FileKeyStore;
use JeslxDev\PasswordScrambler\KeyStore\KeyDescriptor;
use PHPUnit\Framework\TestCase;

final class FileKeyStoreTest extends TestCase
{
    private string $path;

    protected function setUp(): void
    {
        $this->path = sys_get_temp_dir() . '/keys-' . bin2hex(random_bytes(4)) . '.json';
    }

    protected function tearDown(): void
    {
        @unlink($this->path);
    }

    public function testKeysSurviveReload(): void
    {
        (new FileKeyStore($this->path))->addKey(new KeyDescriptor('k1', 'a2V5', 100, 86400));
        (new FileKeyStore($this->path))->addKey(new KeyDescriptor('k2', 'a2V5', 200, 86400));

        $store = new FileKeyStore($this->path);
        $this->assertNotNull($store->getKeyById('k1'));
        $this->assertSame('k2', $store->getActiveKey()->kid);
    }

    public function testKeyFileIsPrivate(): void
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            $this->markTestSkipped('POSIX permissions only');
        }
        (new FileKeyStore($this->path))->addKey(new KeyDescriptor('k1', 'a2V5', 100, 86400));

        $this->assertSame('0600', substr(sprintf('%o', fileperms($this->path)), -4));
    }

    public function testCorruptFileIsNotSilentlyReplaced(): void
    {
        file_put_contents($this->path, '{broken');

        try {
            new FileKeyStore($this->path);
            $this->fail('expected an exception');
        } catch (RuntimeException $e) {
            $this->assertSame('{broken', file_get_contents($this->path));
        }
    }
}
