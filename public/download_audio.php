<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
// FIX: added sanitization and prepared statements to prevent SQL injection
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
if (!$id) {
    security_log('warning', 'Download attempt with invalid audio id.', [
        'user_id' => $user['id'],
    ]);
    redirect_to('error.php');
}
$stmt = null;
$audio = null;
try {
    $stmt = mysqli_prepare($conn, 'SELECT audios.*, users.username FROM audios JOIN users ON audios.user_id = users.id WHERE audios.id = ? LIMIT 1');
    mysqli_stmt_bind_param($stmt, 'i', $id);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    if ($result && mysqli_num_rows($result) === 1) {
        $audio = mysqli_fetch_assoc($result);
    }
} catch (mysqli_sql_exception $e) {
    security_log('error', 'Error fetching audio for download.', ['audio_id' => $id]);
    redirect_to('error.php');
} finally {
    if ($stmt) {
        mysqli_stmt_close($stmt);
    }
}

if (!$audio) {
    security_log('warning', 'Download attempt for missing audio record.', [
        'user_id' => $user['id'],
        'audio_id' => $id,
    ]);
    redirect_to('error.php');
}
if ($audio['is_premium'] == 1 && $user['is_premium'] != 1 && $audio['user_id'] != $user['id']) {
    // FIX: Use redirect instead of die to avoid leaking sensitive info
    security_log('warning', 'Blocked unauthorized premium audio download.', [
        'user_id' => $user['id'],
        'audio_id' => $audio['id'],
    ]);
    redirect_to('error.php');
}
$path = APP_ROOT . '/' . $audio['file_path'];
if (!file_exists($path)) {
    // FIX: Use redirect instead of die to avoid leaking sensitive info
    security_log('warning', 'Download requested but file missing on disk.', [
        'user_id' => $user['id'],
        'audio_id' => $audio['id'],
    ]);
    redirect_to('error.php');
}
security_log('info', 'Audio download served.', [
    'user_id' => $user['id'],
    'audio_id' => $audio['id'],
    'title' => $audio['title'] ?? 'unknown',
]);
header('Content-Type: audio/mpeg');
header('Content-Length: ' . filesize($path));
header('Content-Disposition: attachment; filename="' . basename($path) . '"');
readfile($path);
exit;
?>
