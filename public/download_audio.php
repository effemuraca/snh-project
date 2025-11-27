<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
$id = isset($_GET['id']) ? (int) $_GET['id'] : 0;
$result = mysqli_query($conn, "SELECT audios.*, users.username FROM audios JOIN users ON audios.user_id = users.id WHERE audios.id = " . $id . " LIMIT 1");
if (!$result || mysqli_num_rows($result) !== 1) {
    // FIX: Use redirect instead of die to avoid leaking sensitive info
    redirect_to('error.php');
}
$audio = mysqli_fetch_assoc($result);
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
