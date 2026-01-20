<?php
use Monolog\Handler\StreamHandler;
use Monolog\Logger;
use Monolog\Processor\WebProcessor;

// Disable error display to prevent sensitive data leaks.
ini_set('display_errors', '0');
require_once __DIR__ . '/config.php';

// Basic CSP to mitigate XSS and clickjacking.
header("Content-Security-Policy: script-src 'self'; frame-ancestors 'none';");

// Prevent clickjacking.
header("X-Frame-Options: DENY");

// Enforce HTTPS and HSTS.
$httpsDetected = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['SERVER_PORT'] ?? null) == 443);
if (!$httpsDetected) {
    $requestUri = $_SERVER['REQUEST_URI'] ?? '/';
    header('Location: ' . BASE_URL . $requestUri, true, 301);
    exit;
} else {
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
}

// Setup Monolog for security logging if installed.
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

// Create a new CSRF token for POST requests.
function create_anti_csrf_token(bool $replace = false) : void
{
    if (!isset($_SESSION['anti_csrf_token']) || $replace) {
        $_SESSION['anti_csrf_token'] = bin2hex(random_bytes(ANTI_CSRF_TOKEN_LENGTH));
    }
}

// Validate the CSRF token for POST requests.
function check_anti_csrf_token() : bool
{
    $token = $_POST['anti_csrf_token'] ?? '';
    if (!is_string($token)) {
        return false;
    }
    return isset($_SESSION['anti_csrf_token']) && hash_equals($_SESSION['anti_csrf_token'], $token);
}

// Output a hidden field with the CSRF token for forms.
function add_anti_csrf_token_field() : void
{
    $token = $_SESSION['anti_csrf_token'] ?? '';
    echo '<input type="hidden" name="anti_csrf_token" value="' . htmlspecialchars($token, ENT_QUOTES, 'UTF-8') . '">';
}

// Secure session cookies (HTTP-only, SameSite, etc).
session_start(
    [
        "cookie_secure" => true,
        "cookie_httponly" => true,
        "cookie_samesite" => "Strict",
    ]
);
create_anti_csrf_token();

// Safely redirect to internal or external URLs.
function redirect_to($path)
{
    if (preg_match('/^https?:/i', $path)) {
        header('Location: ' . $path);
    } else {
        header('Location: ' . BASE_URL . '/' . ltrim($path, '/'));
    }
    exit;
}

// Log security events centrally.
function security_log($level, $message, array $context = [])
{
    global $securityLogger;
    if (!$securityLogger) {
        return;
    }

    try {
        $securityLogger->log($level, $message, $context);
    } catch (Throwable $exception) {
        // Never let logging failures break the request lifecycle.
    }
}

// Securely destroy the session to prevent fixation and hijacking.
function secure_session_destroy()
{
    // Skip if no active session exists.
    if (session_status() !== PHP_SESSION_ACTIVE) {
        return;
    }

    // Purge in-memory session data first so nothing from this request survives.
    $_SESSION = [];
    session_unset();

    // Expire the session cookie so the browser cannot keep presenting the old ID.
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

    // Destroy the server-side record and close the session to free locks.
    session_destroy();
    session_write_close();
}

// Enforce a strong password policy (length + complexity).
function is_password_strong(string $password): bool
{
    // Min 10 chars, 1 uppercase, 1 lowercase, 1 number, 1 special char
    return preg_match('/^(?=.*[A-Z])(?=.*[a-z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}$/', $password);
}

function current_user() : ?array
{
    if (session_status() === PHP_SESSION_NONE) {
        return null;
    }
    return $_SESSION['user'];
}

function is_logged_in() : bool
{
    return isset($_SESSION['user']);
}

function update_last_activity()
{
    $_SESSION['last_activity'] = time();
}

// Enforce inactivity timeout.
function require_activity()
{
    if (!isset($_SESSION['last_activity']) || $_SESSION['last_activity'] < time() - SESSION_TIMEOUT) {
        security_log('info', 'Session expired due to inactivity.', [
            'user' => $_SESSION['user']['email'] ?? 'guest',
        ]);
        secure_session_destroy();
        redirect_to('login.php');
    }
    update_last_activity();
}

// Require a logged-in session and return the user payload.
function require_login() : array
{
    if (!is_logged_in()) {
        security_log('warning', 'Access control blocked unauthenticated request.');
        redirect_to('login.php');
    }
    require_activity();
    return current_user();
}

// Require an admin user; otherwise redirect to the dashboard.
function require_admin()
{
    $user = require_login();
    if ($user['is_admin'] !== 1) {
        security_log('warning', 'Access control blocked non-admin request.', [
            'user' => $user['username'] ?? 'guest',
        ]);
        redirect_to('dashboard.php');
    }
    return $user;
}

// Redirect authenticated users away from public pages.
function require_no_login()
{
    if (is_logged_in()) {
        redirect_to('dashboard.php');
    }
}

// Store the user in session and rotate the session ID.
function login_user(array $user)
{
    // Regenerate session ID to prevent session fixation.
    session_regenerate_id(true);
    $_SESSION['user'] = $user;
    create_anti_csrf_token(true);
    update_last_activity();
}

// Wrapper to tear down the session on logout.
function logout_user()
{
    secure_session_destroy();
}

// Send transactional emails for authentication flows.
function send_email($email, $type, $token)
{
    $headers = "From: no-reply@musichub.com\r\n";
    $headers .= "Content-Type: text/plain; charset=UTF-8\r\n";

    if ($type === 'VerifyReg') {
        $link = BASE_URL . '/verify_registration.php?token=' . urlencode($token);
        $subject = 'Confirm your registration';
        $message = 'Click the link to confirm your registration ' . $link . "\n\n"
                 . 'This link will expire in ' . TOKEN_EXPIRATION_MINUTES . ' minutes. If you did not request a registration, please ignore this email.';
    } elseif ($type === 'ResetPwd') {
        $link = BASE_URL . '/reset_password.php?token=' . urlencode($token);
        $subject = 'Password reset';
        $message = 'Click the link to reset your password: ' . $link . "\n\n"
                 . 'This link will expire in ' . TOKEN_EXPIRATION_MINUTES . ' minutes. If you did not request a password reset, please ignore this email.';
    } elseif ($type === 'AlertReg') {
        $subject = 'Registration alert';
        $message = "We detected a registration attempt using your email address.\n\n"
                 . "If it was you, please ingore this email.";
    } elseif ($type === 'LoginLock') {
        $subject = 'Login Alert';
        $message = "We detected too many failed attempts to login with your email.\n\n"
                 . "We have currently blocked your account for " . (LOCK_ACCOUNT_DURATION / 60) . " minutes.\n\n"
                 . "Please consider changing your password if it was not you.";
    } elseif ($type === 'PwdChangeLock') {
        $subject = 'Password Change Alert';
        $message = "We detected too many failed attempts to change your password.\n\n"
                 . "We have currently blocked your account for " . (LOCK_ACCOUNT_DURATION / 60) . " minutes.\n\n"
                 . "Please consider changing your password if it was not you.";
    } elseif ($type === 'PwdChange') {
        $subject = 'Password Change Notification';
        $message = "Your password has been changed correctly.\n\n"
                 . "If it was not you, reset your password as soon as possible.";
    } else {
        $subject = 'Security alert';    
        $message = "We detected potentially suspicious activity with your account. Please change your password immediately.";
    }

    return mail($email, $subject, $message, $headers);
}

// Password hashing and verification helpers.
function hash_password_secure($password)
{
    if ($password === '') {
        return '';
    }

    if (!defined('PASSWORD_ARGON2ID')) {
        security_log('error', 'Argon2id hashing is unavailable in this PHP build.', []);
        throw new RuntimeException('Argon2id hashing is unavailable in this PHP build.');
    }

    $hash = password_hash($password, PASSWORD_ARGON2ID);
    if ($hash === false) {
        security_log('error', 'Password hashing failed using Argon2id.', []);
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

// Length helper that works with multibyte strings when available.
function safe_strlen($value)
{
    return function_exists('mb_strlen') ? mb_strlen($value, 'UTF-8') : strlen($value);
}

// Sanitize user-supplied text based on a simple field type.
function sanitize_string($value, $type)
{
    if (!is_string($value)) {
        return null;
    }

    $value = trim($value ?? '');
    if ($value === '') {
        return null;
    }

    $limits = [
        'username' => ['min' => 3, 'max' => 32],
        'password' => ['min' => 10, 'max' => 64],
        'title' => ['min' => 1, 'max' => 150],
        'content' => ['min' => 1, 'max' => 20000],
    ];

    if (!isset($limits[$type])) {
        return null;
    }

    $limit = $limits[$type];
    $length = safe_strlen($value);

    if ($length < $limit['min'] || $length > $limit['max']) {
        return null;
    }

    if ($type !== 'password') {
        $value = strip_tags($value);
    }

    return $value;
}

// Accept only positive integer ids.
function sanitize_int_id($value)
{
    if (!is_string($value) && !is_int($value)) {
        return null;
    }
    $value = trim($value ?? '');
    if ($value === '') {
        return null;
    }
    return filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) ?: null;
}

// Accept only hex tokens of the expected length.
function sanitize_hex_token($value)
{
    if (!is_string($value)) {
        return null;
    }
    $value = trim($value ?? '');
    $tokenLength = TOKEN_BYTE_LENGTH * 2;
    if ($value === '' || !preg_match('/^[0-9a-fA-F]{' . $tokenLength . '}$/', $value)) {
        return null;
    }
    return $value;
}

// Validate email addresses.
function sanitize_email($value)
{
    if (!is_string($value)) {
        return null;
    }
    $value = trim($value ?? '');
    if ($value === '') {
        return null;
    }
    return filter_var($value, FILTER_VALIDATE_EMAIL) ?: null;
}

// Validate uploaded files by structure, extension, and MIME type.
function validate_uploaded_file(array $file, array $allowedExtensions, array $allowedMimeTypes): ?string
{
    // Check for proper file structure.
    if (!isset($file['error']) || is_array($file['error'])) {
        return 'Invalid file parameters.';
    }

    // Check for upload errors.
    switch ($file['error']) {
        case UPLOAD_ERR_OK:
            break;
        case UPLOAD_ERR_NO_FILE:
            return 'No file sent.';
        case UPLOAD_ERR_INI_SIZE:
        case UPLOAD_ERR_FORM_SIZE:
            return 'Exceeded filesize limit.';
        default:
            return 'Unknown errors.';
    }

    // Ensure file was uploaded via HTTP POST.
    if (!isset($file['tmp_name']) || !is_uploaded_file($file['tmp_name'])) {
        return 'Invalid file upload.';
    }

    $originalName = basename($file['name']);
    $extension = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));

    // Validate file extension.
    if (!in_array($extension, $allowedExtensions, true)) {
        return 'Invalid file extension.';
    }

    // Validate MIME type to prevent malicious uploads.
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mimeType = $finfo->file($file['tmp_name']);

    if (!in_array($mimeType, $allowedMimeTypes, true)) {
        return 'Invalid file content.';
    }

    return null;
}

// Sanitize a filename for a safe Content-Disposition header.
function sanitize_filename_for_download(string $str) : string
{
    // Remove control characters and newlines to prevent header injection.
    $str = preg_replace('/[\x00-\x1F\x7F]/', '', $str);
    
    // Replace reserved filesystem characters with underscores.
    $str = preg_replace('/[<>:"\/\\\\|?*]/', '_', $str);
    
    // Trim leading/trailing dots and spaces (Windows compatibility).
    $str = trim($str, " .");
    
    // If the result is empty, return a safe fallback filename.
    if (empty($str)) {
        return 'audio_track';
    }
    return $str;
}

class InternalException extends Exception {
    private $logType;
    private $logMessage;
    private $logContext;

    public function __construct($logType, $logMessage, $logContext = [], $code = 0, Exception $previous = null)
    {
        parent::__construct($logMessage, $code, $previous);
        $this->logType = $logType;
        $this->logMessage = $logMessage;
        $this->logContext = $logContext;
    }

    public function getLogType()
    {
        return $this->logType;
    }

    public function getLogMessage()
    {
        return $this->logMessage;
    }

    public function getLogContext()
    {
        return $this->logContext;
    }
}
?>
