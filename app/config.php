<?php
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

define('DB_HOST', $env('DB_HOST', 'localhost'));
define('DB_USER', $env('DB_USER', 'root'));
define('DB_PASS', $env('DB_PASS', ''));
define('DB_NAME', $env('DB_NAME', 'music_site'));

$baseUrl = $env('BASE_URL');
if (!$baseUrl) {
	$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['SERVER_PORT'] ?? null) == 443);
	$scheme = $https ? 'https' : 'http';
	$host = $_SERVER['HTTP_HOST'] ?? 'localhost';
	$scriptName = $_SERVER['SCRIPT_NAME'] ?? '/';
	$directory = str_replace('\\', '/', rtrim(dirname($scriptName), '/'));
	$directory = $directory === '/' ? '' : $directory;
	$baseUrl = $scheme . '://' . $host . $directory;
}

define('BASE_URL', rtrim($baseUrl, '/'));
define('APP_ROOT', realpath(__DIR__ . '/..'));
define('UPLOAD_DIR', APP_ROOT . '/uploads/audio/');
define('UPLOAD_RELATIVE_PATH', 'uploads/audio/');
?>
