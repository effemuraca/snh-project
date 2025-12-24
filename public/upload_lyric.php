<?php
require __DIR__ . '/../app/bootstrap.php';
$user = require_login();
require_activity();
update_last_activity();

function evaluate_request() : string
{
    global $user;
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawAuthor = filter_input(INPUT_POST, 'author', FILTER_UNSAFE_RAW) ?? '';
    $rawTitle = filter_input(INPUT_POST, 'title', FILTER_UNSAFE_RAW) ?? '';
    $rawContent = filter_input(INPUT_POST, 'content', FILTER_UNSAFE_RAW) ?? '';
    $author = sanitize_string($rawAuthor, 'author');
    $title = sanitize_string($rawTitle, 'title');
    $content = sanitize_string($rawContent, 'content');
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    
    if (!$author) {
        return 'Author is required.';
    } elseif (!$title) {
        return 'Title is required.';
    } elseif (!$content) {
        return 'Lyrics content is required.';
    }

    try {
        db_insert_lyric($user['id'], $author, $title, $content, $isPremium);
        security_log('info', 'Lyric upload recorded.', [
            'user_id' => $user['id'],
            'author' => $author,
            'title' => $title,
        ]);
        redirect_to('dashboard.php');
    } catch (Exception $e) {
        security_log('error', 'Database error during lyric upload.', ['user_id' => $user['id']]);
        return 'Failed to save lyric. Please try again.';
    }
    return '';
}

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Lyric upload blocked due to invalid CSRF token.', [
            'user_id' => $user['id'],
        ]);
        $error = 'Invalid request. Please try again.';
    } else {
        try {
            $error = evaluate_request();
            if ($error) {
                security_log('warning', 'Lyric upload failed.', [
                    'user_id' => $user['id'],
                    'error' => $error,
                ]);
            }
        } catch (Exception $e) {
            security_log('error', 'Unhandled error during lyric upload.', [
                'user_id' => $user['id'],
                'error' => $e->getMessage(),
            ]);
            $error = 'Failed to save lyric. Please try again.';
        }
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
            <p class="error flash"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>
        <form method="POST" class="stack-form">
            <input type="hidden" name="anti_csrf_token" value="<?php echo htmlspecialchars($_SESSION['anti_csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">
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
