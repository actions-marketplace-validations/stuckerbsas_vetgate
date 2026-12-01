<?php
// FIXTURE-RULES: DEBUG_CONSOLE_OUTPUT, EMPTY_CATCH_BLOCK, SELF_RECURSION

function debug_cases($x)
{
    var_dump($x); // EXPECT: DEBUG_CONSOLE_OUTPUT
    print_r($x); // EXPECT: DEBUG_CONSOLE_OUTPUT
    dd($x); // EXPECT: DEBUG_CONSOLE_OUTPUT
    $s = print_r($x, true); // SAFE: returns a string
    try {
        risky();
    } catch (Exception $e) {} // EXPECT: EMPTY_CATCH_BLOCK
    try {
        risky();
    } catch (Exception $e) { // SAFE: comment explains
        // ignored: best effort cleanup
    }
    return $s;
}

function depth($node)
{
    return $node ? 1 + depth($node->child) : 0; // EXPECT: SELF_RECURSION
}

class Tree
{
    public function walk($n)
    {
        foreach ($n->children as $c) {
            $this->walk($c); // EXPECT: SELF_RECURSION
        }
    }

    public function flatten($nodes)
    {
        return array_map(fn($n) => $this->flatten($n->children), $nodes); // EXPECT: SELF_RECURSION
    }

    public function count($items)
    {
        return count($items); // SAFE: builtin, not a self call
    }
}
