<?php
function make_multiplier($factor)
{
    return create_function('$a', 'return $a * ' . $factor . ';');
}

$double = make_multiplier(2);
echo implode(',', array_map($double, [1, 2, 3]));
