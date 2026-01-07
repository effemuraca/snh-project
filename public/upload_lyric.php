<?php
require_once __DIR__ . '/../app/bootstrap.php';
$user = require_login();

function evaluate_request(): array
{
    global $user;
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawTitle = $_POST['title'] ?? '';
    $rawContent = $_POST['content'] ?? '';
    $title = sanitize_string($rawTitle, 'title');
    $content = sanitize_string($rawContent, 'content');
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    
    if (!$title) {
        return ['type' => 'error', 'text' => 'Title is required.'];
    } elseif (!$content) {
        return ['type' => 'error', 'text' => 'Lyrics content is required.'];
    }

    try {
        try {
            db_insert_lyric($user['id'], $title, $content, $isPremium);
        } catch (Exception $e) {
            if ($e->getMessage() === 'duplicate') {
                return ['type' => 'error', 'text' => 'You already uploaded lyrics with this title.'];
            }
            throw $e;
        }
        security_log('info', 'Lyric upload recorded.', [
            'user_id' => $user['id'],
            'title' => $title,
        ]);
    } catch (Exception $e) {
        security_log('error', 'Database error during lyric upload.', ['user_id' => $user['id']]);
        return ['type' => 'error', 'text' => 'Failed to save lyric. Please try again.'];
    }
    return ['type' => 'success', 'text' => 'Lyric uploaded successfully.'];
}

$message = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Lyric upload blocked due to invalid CSRF token.', [
            'user_id' => $user['id'],
        ]);
        $message = ['type' => 'error', 'text' => 'Invalid request. Please try again.'];
    } else {
        $message = evaluate_request();
        if ($message && (($message['type'] ?? '') === 'error')) {
            security_log('warning', 'Lyric upload failed.', [
                'user_id' => $user['id'],
                'error' => $message['text'] ?? 'unknown',
            ]);
        }
    }
}

$pageTitle = 'Upload Lyrics';
$bodyClass = 'form-body';

include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>

<main class="form-shell">
    <div class="form-card">
        <h1>Upload Lyrics</h1>
        <?php include __DIR__ . '/../partials/message.php'; ?>
        <form method="POST" class="stack-form">
            <input type="hidden" name="anti_csrf_token" value="<?php echo htmlspecialchars($_SESSION['anti_csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">
            <label>Title</label>
            <input type="text" name="title" pattern=".{1,150}" title="Title must be between 1 and 150 characters." required>
            <label>Lyrics</label>
            <textarea name="content" pattern=".{1,20000}" title="Lyrics must be between 1 and 20000 characters." rows="10" required></textarea>
            <label class="checkbox">
                <input type="checkbox" name="is_premium"> Premium content
            </label>
            <button type="submit">Save Lyric</button>
        </form>
    </div>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
