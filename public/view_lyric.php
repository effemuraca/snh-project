<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
$id = isset($_GET['id']) ? (int) $_GET['id'] : 0;
$result = mysqli_query($conn, "SELECT lyrics.*, users.username FROM lyrics JOIN users ON lyrics.user_id = users.id WHERE lyrics.id = " . $id . " LIMIT 1");
$lyric = $result && mysqli_num_rows($result) === 1 ? mysqli_fetch_assoc($result) : null;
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
