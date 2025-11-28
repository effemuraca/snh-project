<?php
use Monolog\Handler\StreamHandler;
use Monolog\Logger;
use Monolog\Processor\WebProcessor;

// FIX: display_errors to 0 to avoid leaking sensitive info
ini_set('display_errors', '0');
require __DIR__ . '/config.php';

# FIX: Enforce HTTPS and HSTS headers
if (FORCE_HTTPS && !headers_sent()) {
    // Verify if the request is already HTTPS
    $httpsDetected = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['SERVER_PORT'] ?? null) == 443)
        || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower($_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https');

    $host = $_SERVER['HTTP_HOST'] ?? '';
    // If the request is not HTTPS, redirect to the HTTPS version
    if ($host && !$httpsDetected) {
        $requestUri = $_SERVER['REQUEST_URI'] ?? '/';
        header('Location: https://' . $host . $requestUri, true, 301); // Permanent redirect
        exit;
    }

    // If the connection is HTTPS, set the HSTS header to enforce HTTPS on future requests
    if ($httpsDetected) {
        $hsts = 'max-age=' . max(HSTS_MAX_AGE, 0); // Duration in seconds of the HSTS policy
        if (HSTS_INCLUDE_SUBDOMAINS) {
            $hsts .= '; includeSubDomains'; // Apply HSTS to subdomains as well
        }
        header('Strict-Transport-Security: ' . $hsts); // Send the HSTS header to the browser
    }
}

// FIX: centralize user-facing errors so responses never leak internal details
if (!defined('GENERIC_ERROR_MESSAGE')) {
    define('GENERIC_ERROR_MESSAGE', 'Unable to process request.');
}

// FIX: setup Monolog for security logging  
$securityLogger = null;
$autoloadPath = APP_ROOT . '/vendor/autoload.php';
if (file_exists($autoloadPath)) {
    require_once $autoloadPath;
}

if (class_exists(Logger::class)) {
    $logDirectory = APP_ROOT . '/storage/logs';
    if (!is_dir($logDirectory)) {
        mkdir($logDirectory, 0700, true);
    }

    $securityLogger = new Logger('security');
    try {
        $handler = new StreamHandler($logDirectory . '/security.log', Logger::INFO, true, 0640);
        $securityLogger->pushHandler($handler);
        $securityLogger->pushProcessor(new WebProcessor());
    } catch (Throwable $exception) {
        $securityLogger = null;
    }
}

// FIX: secure session configuration
session_start(
     [
        "cookie_secure" => true,
        "cookie_httponly" => true,
        "cookie_samesite" => "Strict",
     ]
);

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
// FIX: Created security_log to standardize logging with context
function security_log($level, $message, array $context = [])
{
    global $securityLogger;
    if (!$securityLogger) {
        return;
    }

    if (!isset($context['user'])) {
        $context['user'] = $_SESSION['user']['username'] ?? 'guest';
    }

    if (!isset($context['request_uri']) && isset($_SERVER['REQUEST_URI'])) {
        $context['request_uri'] = $_SERVER['REQUEST_URI'];
    }

    if (!isset($context['ip']) && isset($_SERVER['REMOTE_ADDR'])) {
        $context['ip'] = $_SERVER['REMOTE_ADDR'];
    }

    try {
        $securityLogger->log($level, $message, $context);
    } catch (Throwable $exception) {
        // Never let logging failures break the request lifecycle
    }
}

function contains_attack_pattern($value)
{
    if (!is_string($value) || $value === '') {
        return false;
    }

    $patterns = [
        '/<\s*script\b/i',
        '/on(?:error|load)\s*=\s*/i,
        '/\bUNION\s+SELECT\b/i,
        '/\bDROP\s+(?:TABLE|DATABASE)\b/i,
        '/\bOR\b\s+1\s*=\s*1/i,
        '/;\s*(?:--|drop|select)/i'
    ];

    foreach ($patterns as $pattern) {
        if (preg_match($pattern, $value)) {
            return true;
        }
    }

    return false;
}

function log_if_attack_pattern($value, $field, $action)
{
    if (!contains_attack_pattern($value)) {
        return false;
    }

    security_log('warning', 'Request blocked due to attack pattern.', [
        'field' => $field,
        'action' => $action,
    ]);

    return true;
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
        security_log('warning', 'Access control blocked unauthenticated request.');
        redirect_to('login.php');
    }
}

function require_admin()
{
    $user = current_user();
    if (!$user || $user['is_admin'] != 1) {
        security_log('warning', 'Access control blocked non-admin request.', [
            'user' => $user['username'] ?? 'guest',
        ]);
        redirect_to('dashboard.php');
    }
}

// FIX: Added refresh_session_user to update session user data
function refresh_session_user($conn, $userId)
{
    $stmt = mysqli_prepare($conn, 'SELECT * FROM users WHERE id = ? LIMIT 1');
    if (!$stmt) {
        return;
    }
    mysqli_stmt_bind_param($stmt, 'i', $userId);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    if ($result && mysqli_num_rows($result) === 1) {
        $_SESSION['user'] = mysqli_fetch_assoc($result);
    }
    mysqli_stmt_close($stmt);
}

function send_reset_email($email, $token)
{
    $link = rtrim(BASE_URL, '/') . '/reset_password.php?token=' . urlencode($token);
    $subject = 'Password reset';
    $message = 'Click the link to reset your password: ' . $link;
    @mail($email, $subject, $message);
}
// FIX: Created sanitization functions to prevent invalid data

function sanitize_person_name($value)
{
    $value = trim($value ?? '');
    if ($value === '' || !preg_match('/^[A-Za-z][A-Za-z \'-]{0,98}[A-Za-z]$/', $value)) {
        return null;
    }
    return $value;
}

function sanitize_email_address($value)
{
    $value = trim($value ?? '');
    $email = filter_var($value, FILTER_VALIDATE_EMAIL);
    return $email ?: null;
}

function sanitize_username($value)
{
    $value = trim($value ?? '');
    if ($value === '' || !preg_match('/^[A-Za-z0-9_\-]{3,50}$/', $value)) {
        return null;
    }
    return $value;
}

function sanitize_password_raw($value)
{
    return trim($value ?? '');
}

// FIX: Created secure password hashing and verification functions
function hash_password_secure($password)
{
    if ($password === '') {
        return '';
    }

    if (!defined('PASSWORD_ARGON2ID')) {
        throw new RuntimeException('Argon2id hashing is unavailable in this PHP build.');
    }

    $hash = password_hash($password, PASSWORD_ARGON2ID);
    if ($hash === false) {
        throw new RuntimeException('Unable to hash password with Argon2id.');
    }

    return $hash;
}

function verify_password_secure($password, $hash)
{
    if ($hash === '' || $password === '') {
        return false;
    }

    return password_verify($password, $hash);
}

function sanitize_song_title($value)
{
    $value = trim($value ?? '');
    if ($value === '' || strlen($value) > 150) {
        return null;
    }
    if (!preg_match('/^[A-Za-z0-9 .,!\'"\-()]+$/', $value)) {
        return null;
    }
    return strip_tags($value);
}

function sanitize_song_lyrics($value)
{
    $value = trim($value ?? '');
    if ($value === '' || strlen($value) > 20000) {
        return null;
    }
    if (!preg_match('/^[A-Za-z0-9 .,!\'"\-()\r\n]+$/', $value)) {
        return null;
    }
    return strip_tags($value);
}

function sanitize_author_name($value)
{
    $value = trim($value ?? '');
    if ($value === '' || strlen($value) > 120) {
        return null;
    }
    // Allow stage names with letters, numbers, spaces, apostrophes, ampersands, dots, and hyphens
    if (!preg_match("/^[A-Za-z0-9](?:[A-Za-z0-9 .'&-]{0,118}[A-Za-z0-9])?$/", $value)) {
        return null;
    }
    return $value;
}

function sanitize_int_id($value)
{
    if ($value === null || $value === '') {
        return null;
    }
    return filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) ?: null;
}

function sanitize_hex_token($value)
{
    $value = trim($value ?? '');
    if ($value === '' || !preg_match('/^[A-Fa-f0-9]{32}$/', $value)) {
        return null;
    }
    return $value;
}
?>
