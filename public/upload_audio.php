<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawAuthor = filter_input(INPUT_POST, 'author', FILTER_SANITIZE_FULL_SPECIAL_CHARS) ?? '';
    $rawTitle = filter_input(INPUT_POST, 'title', FILTER_SANITIZE_FULL_SPECIAL_CHARS) ?? '';
    $attackDetected = log_if_attack_pattern($rawAuthor, 'author', 'upload_audio')
        || log_if_attack_pattern($rawTitle, 'title', 'upload_audio');
    $author = $attackDetected ? null : (preg_match('/^[A-Za-z0-9](?:[A-Za-z0-9 .\'&-]{0,118}[A-Za-z0-9])?$/', trim($rawAuthor)) ? trim($rawAuthor) : null);
    $title = $attackDetected ? null : (strlen(trim($rawTitle)) <= 150 && preg_match('/^[A-Za-z0-9 .,!\'"\-()]+$/', trim($rawTitle)) ? strip_tags(trim($rawTitle)) : null);
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    $hasError = false;
    if (!$author) {
        $hasError = true;
        $error = 'Author is required.';
    } elseif (!$title) {
        $hasError = true;
        $error = 'Title is required.';
    } elseif (!isset($_FILES['audio']) || !$_FILES['audio']['tmp_name']) {
        $hasError = true;
        $error = 'Audio file is required.';
    }

    if (!$hasError) {
        if (!is_dir(UPLOAD_DIR)) {
            mkdir(UPLOAD_DIR, 0777, true);
        }
        $originalName = basename($_FILES['audio']['name']);
        $attackDetected = $attackDetected || log_if_attack_pattern($originalName, 'audio_filename', 'upload_audio');
        if ($attackDetected) {
            $hasError = true;
            $error = 'Invalid audio filename.';
        }
        $safeName = preg_replace('/[^A-Za-z0-9._-]/', '_', $originalName);
        $filename = time() . '_' . $safeName;
        $destination = UPLOAD_DIR . $filename;
        if (!$hasError && !move_uploaded_file($_FILES['audio']['tmp_name'], $destination)) {
            $hasError = true;
            $error = 'Failed to upload audio file.';
        } else if (!$hasError) {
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
                } else {
                    $hasError = true;
                    $error = 'Failed to save audio info. Please try again.';
                }
                mysqli_stmt_close($stmt);
            } else {
                $hasError = true;
                $error = 'Database error. Please try again.';
            }
        }
    }

    if ($hasError) {
        security_log('warning', 'Audio upload failed.', [
            'user_id' => $user['id'],
            'author' => $author ?? 'invalid',
            'title' => $title ?? 'invalid',
        ]);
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
