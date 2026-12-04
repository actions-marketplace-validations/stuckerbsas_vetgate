<?php
session_start();
setcookie('session_id', session_id(), time() + 3600, '/', '', false, true);
