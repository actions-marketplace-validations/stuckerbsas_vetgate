<?php
session_start();
$sid = session_id();
setcookie('session', $sid, time() + 3600, '/', '', false, true);
header('Location: /home');
