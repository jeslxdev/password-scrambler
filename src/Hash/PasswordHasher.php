<?php
namespace JeslxDev\PasswordScrambler\Hash;

class PasswordHasher
{
    private array $options;
    public function __construct(array $options = [])
    {
        $this->options = array_merge(['memory_cost' => 1<<17, 'time_cost' => 4, 'threads' => 2], $options);
    }

    public function hash(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID, [
            'memory_cost' => $this->options['memory_cost'],
            'time_cost' => $this->options['time_cost'],
            'threads' => $this->options['threads']
        ]);
    }

    public function verify(string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }

    public function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, PASSWORD_ARGON2ID, [
            'memory_cost' => $this->options['memory_cost'],
            'time_cost' => $this->options['time_cost'],
            'threads' => $this->options['threads']
        ]);
    }
}
