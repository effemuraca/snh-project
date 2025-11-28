<?php
require __DIR__ . '/../app/bootstrap.php';

// FIX: added secure_session_destroy to log out any existing sessions
secure_session_destroy();
redirect_to('login.php');
?>
