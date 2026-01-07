<?php
require_once __DIR__ . '/../app/bootstrap.php';
$user = require_login();

function evaluate_request(): array
{
    global $user;
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawTitle = $_POST['title'] ?? '';
    $title = sanitize_string($rawTitle, 'title');
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    
    if (!$title) {
        return ['type' => 'error', 'text' => 'Title is required.'];
    }

    $fileError = validate_uploaded_file($_FILES['audio'] ?? [], ['mp3'], ['audio/mpeg', 'audio/mp3']);
    if ($fileError) {
        return ['type' => 'error', 'text' => $fileError];
    }

    if (!is_dir(UPLOAD_DIR)) {
        if (!mkdir(UPLOAD_DIR, 0777, true)) {
            security_log('error', 'Failed to create upload directory.', [
                'upload_dir' => UPLOAD_DIR,
            ]);
            return ['type' => 'error', 'text' => 'An error occurred. Please try again later.'];
        }
    }

    $newAudioId = 0;
    try {
        $newAudioId = db_insert_audio($user['id'], $title, $isPremium);
        if ($newAudioId === 0) {
            throw new Exception('Insert failed without error');
        }
    } catch (Exception $e) {
        if ($e->getMessage() === 'duplicate') {
            return ['type' => 'error', 'text' => 'You already uploaded an audio with this title.'];
        }
        return ['type' => 'error', 'text' => 'An error occurred. Please try again later.'];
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
        return ['type' => 'error', 'text' => 'An error occurred. Please try again later.'];
    }

    security_log('info', 'Audio upload recorded.', [
        'user_id' => $user['id'],
        'title' => $title,
        'file_id' => $newAudioId,
    ]);
    
    return ['type' => 'success', 'text' => 'Audio uploaded successfully.'];
}

$message = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Audio upload blocked due to invalid CSRF token.', [
            'user_id' => $user['id'],
        ]);
        $message = ['type' => 'error', 'text' => 'Invalid request. Please try again.'];
    } else {
        $message = evaluate_request();
        if ($message && (($message['type'] ?? '') === 'error')) {
            security_log('warning', 'Audio upload failed.', [
                'user_id' => $user['id'],
                'error' => $message['text'] ?? 'unknown',
            ]);
        }
    }
}

$pageTitle = 'Upload Audio';
$bodyClass = 'form-body';

include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>

<main class="form-shell">
    <div class="form-card">
        <h1>Upload MP3</h1>
        <?php include __DIR__ . '/../partials/message.php'; ?>
        <form method="POST" enctype="multipart/form-data" class="stack-form">
            <input type="hidden" name="anti_csrf_token" value="<?php echo htmlspecialchars($_SESSION['anti_csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">
            <label>Title</label>
            <input type="text" name="title" pattern=".{1,150}" title="Title must be between 1 and 150 characters." required>
            <label>Audio File (MP3)</label>
            <input type="file" name="audio" accept="audio/mpeg" required>
            <label class="checkbox">
                <input type="checkbox" name="is_premium"> Premium content
            </label>
            <button type="submit">Upload Audio</button>
        </form>
    </div>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
