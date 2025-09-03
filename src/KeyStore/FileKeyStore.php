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
        if (file_exists($path)) {
            $data = json_decode(file_get_contents($path), true);
            if (is_array($data)) {
                foreach ($data as $item) {
                    $this->keys[$item['kid']] = new KeyDescriptor($item['kid'], $item['k_master'], $item['createdAt'], $item['ttlSeconds']);
                }
            }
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
        file_put_contents($this->path, json_encode($dump, JSON_PRETTY_PRINT));
    }
}
