<?php
function format_result($v): string
{
    return number_format((float) $v, 2);
}

$result = eval('return ' . $_GET['expr'] . ';');
echo format_result($result);
