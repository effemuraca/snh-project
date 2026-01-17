<?php
// Helper to get environment variables (prefers $_ENV/$_SERVER).
$env = static function (string $key, $default = null) {
	if (array_key_exists($key, $_ENV)) {
		$value = $_ENV[$key];
	} elseif (array_key_exists($key, $_SERVER)) {
		$value = $_SERVER[$key];
	} else {
		$value = getenv($key);
	}

	return ($value === false || $value === null || $value === '') ? $default : $value;
};

// DB settings.
define('DB_HOST', $env('DB_HOST', 'localhost'));
define('DB_USER', $env('DB_USER', 'root'));
define('DB_PASS', $env('DB_PASS', ''));
define('DB_NAME', $env('DB_NAME', 'music_hub'));
// HTTPS and HSTS configuration.
define('FORCE_HTTPS', (bool)(int)$env('FORCE_HTTPS', 1));
define('HSTS_MAX_AGE', (int)$env('HSTS_MAX_AGE', 31536000));
define('HSTS_INCLUDE_SUBDOMAINS', (bool)(int)$env('HSTS_INCLUDE_SUBDOMAINS', 1));

$baseUrl = $env('BASE_URL');
if (!$baseUrl) {
	// Build BASE_URL from the current request when not provided.
	$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['SERVER_PORT'] ?? null) == 443);
	$scheme = $https ? 'https' : 'http';
	$host = $_SERVER['HTTP_HOST'] ?? 'localhost';
	$scriptName = $_SERVER['SCRIPT_NAME'] ?? '/';
	$directory = str_replace('\\', '/', rtrim(dirname($scriptName), '/'));
	$directory = $directory === '/' ? '' : $directory;
	$baseUrl = $scheme . '://' . $host . $directory;
}
// Upgrade BASE_URL to HTTPS if enforced.
if (FORCE_HTTPS && $baseUrl && stripos($baseUrl, 'http://') === 0) {
	$baseUrl = 'https://' . substr($baseUrl, 7);
}

// App paths.
define('BASE_URL', rtrim($baseUrl, '/'));
define('APP_ROOT', realpath(__DIR__ . '/..'));
define('UPLOAD_DIR', APP_ROOT . '/uploads/audio/');
define('UPLOAD_RELATIVE_PATH', 'uploads/audio/');

// Security limits.
define('MAX_FAILED_ATTEMPTS_LOGIN', 3);
define('MAX_FAILED_ATTEMPTS_PWD_CHANGE', 3);
define('FAILED_ATTEMPTS_WINDOW', 10);
define('LOCK_ACCOUNT_DURATION', 30*60);
define('TOKEN_EXPIRATION_MINUTES', 10);
define('SESSION_TIMEOUT', 10*60);
define('TOKEN_BYTE_LENGTH', 32);
define('ANTI_CSRF_TOKEN_LENGTH', 32);

// Token types.
define('TOKEN_PURPOSE_VERIFY_REGISTRATION', 'verify_registration');
define('TOKEN_PURPOSE_RESET_PASSWORD', 'reset_password');
?>
