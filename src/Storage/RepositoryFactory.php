<?php
declare(strict_types=1);

namespace JeslxDev\PasswordScrambler\Storage;

use JeslxDev\PasswordScrambler\Storage\PdoPasswordRepository;

final class RepositoryFactory
{
    public static function createPasswordRepository(Database $db, string $table = 'user_passwords'): PdoPasswordRepository
    {
        return new PdoPasswordRepository($db->pdo(), $table);
    }
}
