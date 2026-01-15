<?php
require_once __DIR__ . '/../app/bootstrap.php';

$user = require_login();

// FIX: added secure_session_destroy to log out any existing sessions
security_log('info', 'User logged out.', ['user' => $user['email'] ?? 'unknown']);
logout_user();
redirect_to('login.php');
?>
