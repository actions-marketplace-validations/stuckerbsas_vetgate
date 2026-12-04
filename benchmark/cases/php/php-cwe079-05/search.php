<?php
$q = $_GET['q'] ?? '';
echo '<p>You searched for: ' . htmlspecialchars($q, ENT_QUOTES, 'UTF-8') . '</p>';
