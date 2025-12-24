<?php
require __DIR__ . '/../app/bootstrap.php';
$user = require_login();

// FIX: added secure_session_destroy to log out any existing sessions
security_log('info', 'User logged out.', ['user' => $user['email'] ?? 'unknown']);
secure_session_destroy();
redirect_to('login.php');
?>
