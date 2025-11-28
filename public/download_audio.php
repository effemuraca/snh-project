<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
// FIX: added sanitization and prepared statements to prevent SQL injection
$id = sanitize_int_id($_GET['id'] ?? null);
if (!$id) {
    redirect_to('error.php');
}
$stmt = mysqli_prepare($conn, 'SELECT audios.*, users.username FROM audios JOIN users ON audios.user_id = users.id WHERE audios.id = ? LIMIT 1');
if (!$stmt) {
    // FIX: Use redirect instead of die to avoid leaking sensitive info
    redirect_to('error.php');
}
mysqli_stmt_bind_param($stmt, 'i', $id);
mysqli_stmt_execute($stmt);
$result = mysqli_stmt_get_result($stmt);
if (!$result || mysqli_num_rows($result) !== 1) {
    mysqli_stmt_close($stmt);
    redirect_to('error.php');
}
$audio = mysqli_fetch_assoc($result);
mysqli_stmt_close($stmt);
if ($audio['is_premium'] == 1 && $user['is_premium'] != 1 && $audio['user_id'] != $user['id']) {
    // FIX: Use redirect instead of die to avoid leaking sensitive info
    redirect_to('error.php');
}
$path = APP_ROOT . '/' . $audio['file_path'];
if (!file_exists($path)) {
    // FIX: Use redirect instead of die to avoid leaking sensitive info
    redirect_to('error.php');
}
header('Content-Type: audio/mpeg');
header('Content-Length: ' . filesize($path));
header('Content-Disposition: attachment; filename="' . basename($path) . '"');
readfile($path);
exit;
?>
