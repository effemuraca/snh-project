<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

$user = require_login();

// Process audio upload.
function evaluate_request() : array
{
    global $user;
    // Sanitize input.
    $rawTitle = $_POST['title'] ?? '';
    $title = sanitize_string($rawTitle, 'title');
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    
    if (empty($title)) {
        return ['type' => 'error', 'text' => 'Title is required.'];
    }

    // Validate mime type and extension.
    $fileError = validate_uploaded_file($_FILES['audio'] ?? [], ['mp3'], ['audio/mpeg', 'audio/mp3']);
    if ($fileError) {
        return ['type' => 'error', 'text' => $fileError];
    }

   try {
        if (!is_dir(UPLOAD_DIR)) {
            // 0755 permissions to prevent unauthorized write access.
            if (!mkdir(UPLOAD_DIR, 0755, true)) {
                throw new InternalException('error', 'Failed to create upload directory.', [
                    'upload_dir' => UPLOAD_DIR,
                ]);
            }
        }

        $newAudioId = 0;
        try {
            $newAudioId = db_insert_audio($user['id'], $title, $isPremium);
            if ($newAudioId === 0) {
                throw new InternalException('error', 'Failed to insert audio record in DB.', [
                    'user_id' => $user['id'],
                    'title' => $title,
                ]);
            }
        } catch (mysqli_sql_exception $e) {
            if ($e->getCode() === 1062) {
                return ['type' => 'error', 'text' => 'You have already uploaded an audio with this title.'];
            }
            throw $e;
        }

        // Save file as ID.mp3.
        $destination = UPLOAD_DIR . $newAudioId . '.mp3';
        if (!move_uploaded_file($_FILES['audio']['tmp_name'], $destination)) {
            // Delete DB record if file save fails.
            $deleted = db_delete_audio($newAudioId);
            throw new InternalException('error', 'Failed to move uploaded file.', [
                'user_id' => $user['id'],
                'audio_id' => $newAudioId,
                'rollback_success' => $deleted ? 'yes' : 'no'
            ]);
        }

        security_log('info', 'Audio upload recorded.', [
            'user_id' => $user['id'],
            'title' => $title,
            'file_id' => $newAudioId,
        ]);
        return ['type' => 'success', 'text' => 'Audio uploaded successfully.'];

    } catch (InternalException $e) {
        security_log($e->getLogType(), $e->getLogMessage(), $e->getLogContext());
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during audio upload.', [
            'user_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error during audio upload.', [
            'user_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    }
    return ['type' => 'error', 'text' => 'An error occurred. Please try again later.'];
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
