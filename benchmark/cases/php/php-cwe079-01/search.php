<?php
function results_header(int $n): string
{
    return "<h2>$n results</h2>";
}

echo results_header(3);
echo '<p>You searched for: ' . $_GET['q'] . '</p>';
