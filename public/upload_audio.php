<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawAuthor = $_POST['author'] ?? '';
    $rawTitle = $_POST['title'] ?? '';
    $attackDetected = log_if_attack_pattern($rawAuthor, 'author', 'upload_audio')
        || log_if_attack_pattern($rawTitle, 'title', 'upload_audio');
    $author = $attackDetected ? null : sanitize_author_name($rawAuthor);
    $title = $attackDetected ? null : sanitize_song_title($rawTitle);
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    $hasError = (!$author || !$title || !isset($_FILES['audio']) || !$_FILES['audio']['tmp_name']);

    if (!$hasError) {
        if (!is_dir(UPLOAD_DIR)) {
            mkdir(UPLOAD_DIR, 0777, true);
        }
        $originalName = basename($_FILES['audio']['name']);
        $attackDetected = $attackDetected || log_if_attack_pattern($originalName, 'audio_filename', 'upload_audio');
        if ($attackDetected) {
            $hasError = true;
        }
        $safeName = preg_replace('/[^A-Za-z0-9._-]/', '_', $originalName);
        $filename = time() . '_' . $safeName;
        $destination = UPLOAD_DIR . $filename;
        if (!move_uploaded_file($_FILES['audio']['tmp_name'], $destination)) {
            $hasError = true;
        } else {
            $relativePath = UPLOAD_RELATIVE_PATH . $filename;
            $stmt = mysqli_prepare($conn, 'INSERT INTO audios (user_id, author, title, file_path, is_premium, created_at) VALUES (?, ?, ?, ?, ?, NOW())');
            if ($stmt) {
                mysqli_stmt_bind_param($stmt, 'isssi', $user['id'], $author, $title, $relativePath, $isPremium);
                if (mysqli_stmt_execute($stmt)) {
                    security_log('info', 'Audio upload recorded.', [
                        'user_id' => $user['id'],
                        'author' => $author,
                        'title' => $title,
                        'file' => $filename,
                    ]);
                    mysqli_stmt_close($stmt);
                    redirect_to('dashboard.php');
                }
                mysqli_stmt_close($stmt);
            }
            $hasError = true;
        }
    }

    if ($hasError) {
        security_log('warning', 'Audio upload failed.', [
            'user_id' => $user['id'],
            'author' => $author ?? 'invalid',
            'title' => $title ?? 'invalid',
        ]);
        $error = GENERIC_ERROR_MESSAGE;
    }
}
$pageTitle = 'Upload Audio';
include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>
<main class="layout narrow">
    <section class="panel">
        <h1>Upload MP3</h1>
        <?php if ($error): ?>
            <p class="error flash"><?php echo $error; ?></p>
        <?php endif; ?>
        <form method="POST" enctype="multipart/form-data" class="stack-form">
            <label>Author</label>
            <input type="text" name="author" required>
            <label>Title</label>
            <input type="text" name="title" required>
            <label>Audio File (MP3)</label>
            <input type="file" name="audio" accept="audio/mpeg">
            <label class="checkbox">
                <input type="checkbox" name="is_premium"> Premium content
            </label>
            <button type="submit">Upload Audio</button>
        </form>
    </section>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
