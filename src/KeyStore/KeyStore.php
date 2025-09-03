<?php
namespace JeslxDev\PasswordScrambler\KeyStore;

interface KeyStore
{
    public function getActiveKey(): KeyDescriptor;
    public function getKeyById(string $kid): ?KeyDescriptor;
    public function addKey(KeyDescriptor $desc): void;
}
