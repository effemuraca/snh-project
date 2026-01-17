<?php
require_once __DIR__ . '/../app/bootstrap.php';

$user = require_login();

// Logout user and destroy session.
security_log('info', 'User logged out.', ['user' => $user['email'] ?? 'unknown']);
logout_user();
redirect_to('login.php');
?>
