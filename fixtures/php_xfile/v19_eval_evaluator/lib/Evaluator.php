<?php
class Evaluator
{
    public function run($expr)
    {
        return eval('return ' . $expr . ';'); // EXPECT: CODE_INJECTION
    }
}
