<?php
use Monolog\Handler\StreamHandler;
use Monolog\Logger;
use Monolog\Processor\WebProcessor;

// FIX: display_errors to 0 to avoid leaking sensitive info
ini_set('display_errors', '0');
require __DIR__ . '/config.php';

# FIX: Enforce HTTPS and HSTS headers
if (!headers_sent()) {
    // Verify if the request is already HTTPS
    $httpsDetected = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['SERVER_PORT'] ?? null) == 443)
        || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower($_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https');

    if (FORCE_HTTPS) {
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
    } elseif ($httpsDetected) {
        // If HTTPS is not forced but we are on HTTPS, clear HSTS
        header('Strict-Transport-Security: max-age=0');
    }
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

function redirect_to($path)
{
    if (preg_match('/^https?:/i', $path)) {
        header('Location: ' . $path);
    } else {
        header('Location: ' . rtrim(BASE_URL, '/') . '/' . ltrim($path, '/'));
    }
    exit;
}

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$conn = mysqli_connect(DB_HOST, DB_USER, DB_PASS, DB_NAME);
if (!$conn) {
    // FIX: Use redirect instead of die to avoid leaking sensitive info
    redirect_to('error.php');
}

// FIX: Created security_log to standardize logging with context
function security_log($level, $message, array $context = [])
{
    global $securityLogger;
    if (!$securityLogger) {
        return;
    }

    if (!isset($context['user'])) {
        $context['user'] = $_SESSION['user']['email'] ?? 'guest';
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
    $message = 'Click the link to reset your password: ' . $link . "\n\n"
             . 'This link will expire in 5 minutes. If you did not request a password reset, please ignore this email.';
    @mail($email, $subject, $message);
}

// FIX: send email
function send_email($email, $type, $token)
{
    $headers = "From: no-reply@musichub.com\r\n";
    $headers .= "Content-Type: text/plain; charset=UTF-8\r\n";

    if ($type === 'VerifyReg') {
        $subject = 'Confirm your registration'; 
        $link = rtrim(BASE_URL, '/') . '/verify_registration.php?token=' . urlencode($token);
        $message = 'Click the link to confirm your registration ' . $link . "\n\n"
                 . 'This link will expire in 5 minutes. If you did not request a registration, please ignore this email.';
    } elseif ($type === 'ResetPwd'){
        $subject = 'Password reset';
        $link = rtrim(BASE_URL, '/') . '/reset_password.php?token=' . urlencode($token);
        $message = 'Click the link to reset your password: ' . $link . "\n\n"
                . 'This link will expire in 5 minutes. If you did not request a password reset, please ignore this email.';
    } elseif ($type === 'AlertReg'){
        $subject = 'Registration alert';
        $message = "We detected a registration attempt using your email address.\n\n If it was you, please ingore this email.";
    } else {
        $subject = 'Security alert';    
        $message = "We detected potentially suspicious activity with your account. Please change your password immediately.";
    }

    return mail($email, $subject, $message, $headers);
}

// FIX: create verification token
function create_verification_token($user_id)
{
    global $conn;
    for ($i = 0; $i < 3; $i++) {
        $token = bin2hex(random_bytes(32));
        $stmt = null;
        try {
            $stmt = mysqli_prepare($conn, 'INSERT INTO verification_token (user_id, token) VALUES (?, ?)');
            mysqli_stmt_bind_param($stmt, 'is', $user_id, $token);
            mysqli_stmt_execute($stmt);
            return $token;
        } catch (mysqli_sql_exception $e) {
            if ($e->getCode() !== 1062) {
                return false;
            }
        } finally {
            if ($stmt) {
                mysqli_stmt_close($stmt);
            }
        }
    }
    return false;
}

// FIX: delete verification token
function delete_verification_token($token)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'DELETE FROM verification_token
                                WHERE token = ?');
        mysqli_stmt_bind_param($stmt, 's', $token);
        mysqli_stmt_execute($stmt);
        return true;
    } catch (mysqli_sql_exception $e) {
        return false;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return false;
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

function safe_strlen($value)
{
    return function_exists('mb_strlen') ? mb_strlen($value, 'UTF-8') : strlen($value);
}

function sanitize_song_title($value)
{
    $value = trim($value ?? '');
    if ($value === '' || safe_strlen($value) > 150) {
        return null;
    }
    // Allow any Unicode letters, marks, numbers, punctuation, symbols, and spacing characters
    if (!preg_match('/^[\p{L}\p{M}\p{N}\p{P}\p{S}\p{Zs}]+$/u', $value)) {
        return null;
    }
    return strip_tags($value);
}

function sanitize_song_lyrics($value)
{
    $value = trim($value ?? '');
    if ($value === '' || safe_strlen($value) > 20000) {
        return null;
    }
    // Permit Unicode punctuation/symbols plus standard whitespace for lyric formatting
    if (!preg_match('/^[\p{L}\p{M}\p{N}\p{P}\p{S}\p{Zs}\r\n\t]+$/u', $value)) {
        return null;
    }
    return strip_tags($value);
}

function sanitize_author_name($value)
{
    $value = trim($value ?? '');
    if ($value === '' || safe_strlen($value) > 120) {
        return null;
    }
    if (!preg_match('/^[\p{L}\p{M}\p{N}\p{P}\p{S}\p{Zs}]+$/u', $value)) {
        return null;
    }
    return strip_tags($value);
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
