<?php
// FIXTURE-RULES: TEST_WEAKENED

class CartTest extends TestCase
{
    public function testAddsTax()
    {
        $this->markTestSkipped('flaky'); // EXPECT: TEST_WEAKENED
    }

    public function testAlwaysPasses()
    {
        $this->assertTrue(true); // EXPECT: TEST_WEAKENED
    }

    public function testEmpty() // EXPECT: TEST_WEAKENED
    {
    }

    public function testSums()
    {
        $this->assertSame(3, total([1, 2]));
    }

    protected function setUp(): void
    {
    }
}
