<?php
namespace JeslxDev\PasswordScrambler\KeyStore;

class FileKeyStore implements KeyStore
{
    private string $path;
    /** @var KeyDescriptor[] */
    private array $keys = [];

    public function __construct(string $path)
    {
        $this->path = $path;
        if (!file_exists($path)) {
            return;
        }

        // fail instead of starting empty: a later addKey() would overwrite the file and lose the keys
        $data = json_decode((string) file_get_contents($path), true);
        if (!is_array($data)) {
            throw new \RuntimeException('key file is not valid JSON');
        }
        foreach ($data as $item) {
            if (!is_array($item) || !isset($item['kid'], $item['k_master'], $item['createdAt'], $item['ttlSeconds'])) {
                throw new \RuntimeException('key file has an invalid entry');
            }
            $this->keys[$item['kid']] = new KeyDescriptor($item['kid'], $item['k_master'], (int) $item['createdAt'], (int) $item['ttlSeconds']);
        }
    }

    public function getActiveKey(): KeyDescriptor
    {
        /** @var KeyDescriptor|null $best */
        $best = null;
        foreach ($this->keys as $k) {
            if ($best === null || $k->createdAt > $best->createdAt) {
                $best = $k;
            }
        }
        if ($best === null) throw new \RuntimeException('no keys available');
        return $best;
    }

    public function getKeyById(string $kid): ?KeyDescriptor
    {
        return $this->keys[$kid] ?? null;
    }

    public function addKey(KeyDescriptor $desc): void
    {
        $this->keys[$desc->kid] = $desc;
        $dump = [];
        foreach ($this->keys as $k) {
            $dump[] = ['kid'=>$k->kid,'k_master'=>$k->k_master,'createdAt'=>$k->createdAt,'ttlSeconds'=>$k->ttlSeconds];
        }
        // write to a private temp file, then replace the key file in one step
        $tmp = $this->path . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $old = umask(0077);
        try {
            $written = file_put_contents($tmp, json_encode($dump, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), LOCK_EX);
        } finally {
            umask($old);
        }
        if ($written === false || !@chmod($tmp, 0600) || !rename($tmp, $this->path)) {
            @unlink($tmp);
            throw new \RuntimeException('could not write key file');
        }
    }
}
