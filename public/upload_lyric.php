<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $author = sanitize_author_name($_POST['author'] ?? null);
    $title = sanitize_song_title($_POST['title'] ?? null);
    $content = sanitize_song_lyrics($_POST['content'] ?? null);
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    $hasError = (!$author || !$title || !$content);

    if (!$hasError) {
        $stmt = mysqli_prepare($conn, 'INSERT INTO lyrics (user_id, author, title, content, is_premium, created_at) VALUES (?, ?, ?, ?, ?, NOW())');
        if ($stmt) {
            mysqli_stmt_bind_param($stmt, 'isssi', $user['id'], $author, $title, $content, $isPremium);
            if (mysqli_stmt_execute($stmt)) {
                mysqli_stmt_close($stmt);
                redirect_to('dashboard.php');
            }
            mysqli_stmt_close($stmt);
        }
        $hasError = true;
    }

    if ($hasError) {
        $error = GENERIC_ERROR_MESSAGE;
    }
}
$pageTitle = 'Upload Lyrics';
include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>
<main class="layout narrow">
    <section class="panel">
        <h1>Upload Lyrics</h1>
        <?php if ($error): ?>
            <p class="error flash"><?php echo $error; ?></p>
        <?php endif; ?>
        <form method="POST" class="stack-form">
            <label>Author</label>
            <input type="text" name="author" required>
            <label>Title</label>
            <input type="text" name="title" required>
            <label>Lyrics</label>
            <textarea name="content" rows="10" required></textarea>
            <label class="checkbox">
                <input type="checkbox" name="is_premium"> Premium content
            </label>
            <button type="submit">Save Lyric</button>
        </form>
    </section>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
