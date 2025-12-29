<?php
require __DIR__ . '/../app/bootstrap.php';
$user = require_login();

function evaluate_request() : string
{
    global $user;
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawTitle = $_POST['title'] ?? '';
    $title = sanitize_string($rawTitle, 'title');
    $author = $user['username'];
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    
    if (!$title) {
        return 'Title is required.';
    }

    $fileError = validate_uploaded_file($_FILES['audio'] ?? [], ['mp3'], ['audio/mpeg', 'audio/mp3']);
    if ($fileError) {
        return $fileError;
    }

    if (!is_dir(UPLOAD_DIR)) {
        if (!mkdir(UPLOAD_DIR, 0777, true)) {
            security_log('error', 'Failed to create upload directory.', [
                'upload_dir' => UPLOAD_DIR,
            ]);
            return 'An error occurred. Please try again later.';
        }
    }

    $newAudioId = 0;
    try {
        $newAudioId = db_insert_audio($user['id'], $author, $title, $isPremium);
        if ($newAudioId === 0) {
            throw new Exception('Insert failed without error');
        }
    } catch (Exception $e) {
        if ($e->getMessage() === 'duplicate') {
            return 'You already uploaded an audio with this title.';
        }
        return 'An error occurred. Please try again later.';
    }

    $destination = UPLOAD_DIR . $newAudioId . '.mp3';

    if (!move_uploaded_file($_FILES['audio']['tmp_name'], $destination)) {
        // Rollback DB entry
        $deleted = db_delete_audio($newAudioId);
        security_log('error', 'File move failed. Rollback executed.', [
            'user_id' => $user['id'], 
            'audio_id' => $newAudioId,
            'rollback_success' => $deleted ? 'yes' : 'no'
        ]);
        return 'An error occurred. Please try again later.';
    }

    security_log('info', 'Audio upload recorded.', [
        'user_id' => $user['id'],
        'author' => $author,
        'title' => $title,
        'file_id' => $newAudioId,
    ]);
    
    redirect_to('dashboard.php');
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
            <label>Title</label>
            <input type="text" name="title" pattern=".{1,150}" required>
            <label>Audio File (MP3)</label>
            <input type="file" name="audio" accept="audio/mpeg" required>
            <label class="checkbox">
                <input type="checkbox" name="is_premium"> Premium content
            </label>
            <button type="submit">Upload Audio</button>
        </form>
    </section>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
