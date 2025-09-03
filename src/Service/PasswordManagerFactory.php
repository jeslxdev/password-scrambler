<?php
declare(strict_types=1);

namespace JeslxDev\PasswordScrambler\Service;

use JeslxDev\PasswordScrambler\Cipher\PasswordCipher;
use JeslxDev\PasswordScrambler\Cipher\CipherConfig;
use JeslxDev\PasswordScrambler\Hash\PasswordHasher;
use JeslxDev\PasswordScrambler\Storage\Database;
use JeslxDev\PasswordScrambler\Storage\RepositoryFactory;
use JeslxDev\PasswordScrambler\KeyStore\KeyStore;
use JeslxDev\PasswordScrambler\Service\PasswordManager;

final class PasswordManagerFactory
{
    public static function createFromDbAndKeyStore(Database $db, KeyStore $keyStore): PasswordManager
    {
        $cipher = new PasswordCipher($keyStore, new CipherConfig());
        $hasher = new PasswordHasher();
        $repo = RepositoryFactory::createPasswordRepository($db);
        return new PasswordManager($cipher, $hasher, $repo);
    }
}
