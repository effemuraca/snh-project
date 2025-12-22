<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
require_activity();
update_last_activity();
$user = current_user();

function evaluate_request() : string
{
    global $user;
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawAuthor = filter_input(INPUT_POST, 'author', FILTER_UNSAFE_RAW) ?? '';
    $rawTitle = filter_input(INPUT_POST, 'title', FILTER_UNSAFE_RAW) ?? '';
    $author = sanitize_author_name($rawAuthor);
    $title = sanitize_song_title($rawTitle);
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    
    if (!$author) {
        return 'Author is required.';
    } elseif (!$title) {
        return 'Title is required.';
    } elseif (!isset($_FILES['audio']) || !$_FILES['audio']['tmp_name']) {
        return 'Audio file is required.';
    }

    if (!is_dir(UPLOAD_DIR)) {
        mkdir(UPLOAD_DIR, 0777, true);
    }
    $originalName = basename($_FILES['audio']['name']);
    $extension = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));
    
    // FIX: Added file type and MIME type validation to prevent malicious uploads
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mimeType = $finfo->file($_FILES['audio']['tmp_name']);
    $allowedMimeTypes = ['audio/mpeg', 'audio/mp3'];

    if (!in_array($extension, ['mp3'], true)) {
        return 'Audio file must be an MP3.';
    } elseif (!in_array($mimeType, $allowedMimeTypes, true)) {
        return 'Invalid file content. Please ensure the file is a valid MP3 audio file.';
    }
    $safeName = preg_replace('/[^A-Za-z0-9._-]/', '_', $originalName);
    $filename = time() . '_' . $safeName;
    $destination = UPLOAD_DIR . $filename;
    
    try {
        if (!move_uploaded_file($_FILES['audio']['tmp_name'], $destination)) {
            return 'Failed to upload audio file.';
        } 
        
        $relativePath = UPLOAD_RELATIVE_PATH . $filename;
        db_insert_audio($user['id'], $author, $title, $relativePath, $isPremium);
        security_log('info', 'Audio upload recorded.', [
            'user_id' => $user['id'],
            'author' => $author,
            'title' => $title,
            'file' => $filename,
        ]);
        redirect_to('dashboard.php');
    } catch (Exception $e) {
        security_log('error', 'Database error during audio upload.', ['user_id' => $user['id']]);
        return 'Failed to save audio info. Please try again.';
    }
    return '';
}

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Audio upload blocked due to invalid CSRF token.', [
            'user_id' => $user['id'],
        ]);
        $error = 'Invalid request. Please try again.';
    } else {
        try {
            $error = evaluate_request();
            if ($error) {
                security_log('warning', 'Audio upload failed.', [
                    'user_id' => $user['id'],
                    'error' => $error,
                ]);
            }
        } catch (Exception $e) {
            security_log('error', 'Unhandled error during audio upload.', [
                'user_id' => $user['id'],
                'error' => $e->getMessage(),
            ]);
            $error = 'Failed to save audio info. Please try again.';
        }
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
            <p class="error flash"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>
        <form method="POST" enctype="multipart/form-data" class="stack-form">
            <input type="hidden" name="anti_csrf_token" value="<?php echo htmlspecialchars($_SESSION['anti_csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">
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
