<?php
use PHPUnit\Framework\TestCase;
use JeslxDev\PasswordScrambler\Hash\PasswordHasher;

class PasswordHasherTest extends TestCase
{
    public function testHashVerify()
    {
    $h = new PasswordHasher(['memory_cost'=>1<<16,'time_cost'=>2,'threads'=>1]);
    $hash = $h->hash('abcXYZ123');
    $this->assertTrue($h->verify('abcXYZ123', $hash));
    }
}
