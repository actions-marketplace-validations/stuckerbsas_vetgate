<?php
require 'lib/Db.php';
require 'lib/Users.php';
$users = new Users(new Db());
$users->findByEmail($_POST['email']);
