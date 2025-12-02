<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawAuthor = filter_input(INPUT_POST, 'author', FILTER_UNSAFE_RAW) ?? '';
    $rawTitle = filter_input(INPUT_POST, 'title', FILTER_UNSAFE_RAW) ?? '';
    $rawContent = filter_input(INPUT_POST, 'content', FILTER_UNSAFE_RAW) ?? '';
    $attackDetected = log_if_attack_pattern($rawAuthor, 'author', 'upload_lyric')
        || log_if_attack_pattern($rawTitle, 'title', 'upload_lyric')
        || log_if_attack_pattern($rawContent, 'content', 'upload_lyric');
    $author = $attackDetected ? null : sanitize_author_name($rawAuthor);
    $title = $attackDetected ? null : sanitize_song_title($rawTitle);
    $content = $attackDetected ? null : sanitize_song_lyrics($rawContent);
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    $hasError = false;
    if (!$author) {
        $hasError = true;
        $error = 'Author is required.';
    } elseif (!$title) {
        $hasError = true;
        $error = 'Title is required.';
    } elseif (!$content) {
        $hasError = true;
        $error = 'Lyrics content is required.';
    }

    if (!$hasError) {
        $stmt = mysqli_prepare($conn, 'INSERT INTO lyrics (user_id, author, title, content, is_premium, created_at) VALUES (?, ?, ?, ?, ?, NOW())');
        if ($stmt) {
            mysqli_stmt_bind_param($stmt, 'isssi', $user['id'], $author, $title, $content, $isPremium);
            if (mysqli_stmt_execute($stmt)) {
                security_log('info', 'Lyric upload recorded.', [
                    'user_id' => $user['id'],
                    'author' => $author,
                    'title' => $title,
                ]);
                mysqli_stmt_close($stmt);
                redirect_to('dashboard.php');
            } else {
                $hasError = true;
                $error = 'Failed to save lyric. Please try again.';
            }
            mysqli_stmt_close($stmt);
        } else {
            $hasError = true;
            $error = 'Database error. Please try again.';
        }
    }

    if ($hasError) {
        security_log('warning', 'Lyric upload failed.', [
            'user_id' => $user['id'],
            'author' => $author ?? 'invalid',
            'title' => $title ?? 'invalid',
        ]);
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
