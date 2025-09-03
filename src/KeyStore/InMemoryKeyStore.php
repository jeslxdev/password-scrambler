<?php
namespace JeslxDev\PasswordScrambler\KeyStore;

class InMemoryKeyStore implements KeyStore
{
    /** @var KeyDescriptor[] */
    private array $keys = [];

    public function __construct(array $keys = [])
    {
        foreach ($keys as $k) {
            $this->keys[$k->kid] = $k;
        }
    }

    public function getActiveKey(): KeyDescriptor
    {
        // return most-recent by createdAt without reindexing the associative map
    /** @var KeyDescriptor|null $best */
    $best = null;
        foreach ($this->keys as $k) {
            if ($best === null || $k->createdAt > $best->createdAt) {
                $best = $k;
            }
        }
        if ($best === null) {
            throw new \RuntimeException('no keys available');
        }
        return $best;
    }

    public function getKeyById(string $kid): ?KeyDescriptor
    {
        return $this->keys[$kid] ?? null;
    }

    public function addKey(KeyDescriptor $desc): void
    {
        $this->keys[$desc->kid] = $desc;
    }
}
