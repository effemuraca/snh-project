<?php
// FIX: display_errors to 0 to avoid leaking sensitive info
ini_set('display_errors', '0');
require __DIR__ . '/config.php';

session_start();

$conn = mysqli_connect(DB_HOST, DB_USER, DB_PASS, DB_NAME);

if (!$conn) {
    // FIX: Use redirect instead of die to avoid leaking sensitive info
    redirect_to('error.php');
}

function redirect_to($path)
{
    if (preg_match('/^https?:/i', $path)) {
        header('Location: ' . $path);
    } else {
        header('Location: ' . rtrim(BASE_URL, '/') . '/' . ltrim($path, '/'));
    }
    exit;
}
// FIX: Securely destroy session to prevent session fixation and hijacking
function secure_session_destroy()
{
    // Skip if no active session exists
    if (session_status() !== PHP_SESSION_ACTIVE) {
        return;
    }

    // Purge in-memory session data first so nothing from the current request
    // survives (assigning [] clears PHP's array, session_unset() clears handler state)
    $_SESSION = [];
    session_unset();

    // Expire the session cookie so the browser cannot keep presenting the old ID
    // even if a fixation attack forced it earlier
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            $params['secure'],
            $params['httponly']
        );
    }

    // Destroy the server-side record and immediately close the session to free locks
    // and prevent any later code from resurrecting the torn-down session
    session_destroy();
    session_write_close();
}

function is_logged_in()
{
    return isset($_SESSION['user']);
}

function current_user()
{
    return is_logged_in() ? $_SESSION['user'] : null;
}

function require_login()
{
    if (!is_logged_in()) {
        redirect_to('login.php');
    }
}

function require_admin()
{
    $user = current_user();
    if (!$user || $user['is_admin'] != 1) {
        redirect_to('dashboard.php');
    }
}

function refresh_session_user($conn, $userId)
{
    $result = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $userId);
    if ($result && mysqli_num_rows($result) === 1) {
        $_SESSION['user'] = mysqli_fetch_assoc($result);
    }
}

function send_reset_email($email, $token)
{
    $link = rtrim(BASE_URL, '/') . '/reset_password.php?token=' . urlencode($token);
    $subject = 'Password reset';
    $message = 'Click the link to reset your password: ' . $link;
    @mail($email, $subject, $message);
}
?>
