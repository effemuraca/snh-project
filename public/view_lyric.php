<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
// FIX: added sanitization and prepared statements to prevent SQL injection
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
if (!$id) {
    redirect_to('error.php');
}
$stmt = mysqli_prepare($conn, 'SELECT lyrics.*, users.username FROM lyrics JOIN users ON lyrics.user_id = users.id WHERE lyrics.id = ? LIMIT 1');
if (!$stmt) {
    redirect_to('error.php');
}
mysqli_stmt_bind_param($stmt, 'i', $id);
mysqli_stmt_execute($stmt);
$result = mysqli_stmt_get_result($stmt);
$lyric = $result && mysqli_num_rows($result) === 1 ? mysqli_fetch_assoc($result) : null;
mysqli_stmt_close($stmt);
if (!$lyric) {
    // FIX: Use redirect instead of die to avoid leaking sensitive info
    redirect_to('error.php');
}
if ($lyric['is_premium'] == 1 && $user['is_premium'] != 1 && $lyric['user_id'] != $user['id']) {
    // FIX: Use redirect instead of die to avoid leaking sensitive info
    redirect_to('error.php');
}
$pageTitle = $lyric['title'];
include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>
<main class="layout narrow">
    <section class="panel">
        <h1><?php echo $lyric['title']; ?></h1>
        <p class="meta">Author: <?php echo $lyric['author']; ?> &middot; Uploaded by <?php echo $lyric['username']; ?></p>
        <?php if ($lyric['is_premium']): ?><p class="tag">Premium</p><?php endif; ?>
        <pre class="lyrics-block"><?php echo $lyric['content']; ?></pre>
    </section>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
