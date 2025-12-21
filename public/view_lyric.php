<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
require_activity();
update_last_activity();
$user = current_user();

function get_lyric_data() {
    global $user;
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if (!$id) {
        redirect_to('error.php');
    }
    try {
        $lyric = db_get_lyric_with_user($id);

        if (!$lyric) {
            // FIX: Use redirect instead of die to avoid leaking sensitive info
            redirect_to('error.php');
        }
        if ((int)$lyric['is_premium'] === 1 && (int)$user['is_premium'] !== 1 && (int)$lyric['user_id'] !== (int)$user['id']) {
            // FIX: Use redirect instead of die to avoid leaking sensitive info
            redirect_to('error.php');
        }
        return $lyric;
    } catch (Exception $e) {
        security_log('error', 'Failed to retrieve lyric for view.', [
            'requested_id' => $id,
            'user_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
        redirect_to('error.php');
    }
}

$lyric = get_lyric_data();
$safeTitle = htmlspecialchars($lyric['title'] ?? '', ENT_QUOTES, 'UTF-8');
$safeAuthor = htmlspecialchars($lyric['author'] ?? '', ENT_QUOTES, 'UTF-8');
$safeUsername = htmlspecialchars($lyric['username'] ?? '', ENT_QUOTES, 'UTF-8');
$safeContent = nl2br(htmlspecialchars($lyric['content'] ?? '', ENT_QUOTES, 'UTF-8'));
$pageTitle = $safeTitle;

include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>

<main class="layout narrow">
    <section class="panel">
        <h1><?php echo $safeTitle; ?></h1>
        <p class="meta">Author: <?php echo $safeAuthor; ?> &middot; Uploaded by <?php echo $safeUsername; ?></p>
        <?php if ($lyric['is_premium']): ?><p class="tag">Premium</p><?php endif; ?>
        <pre class="lyrics-block"><?php echo $safeContent; ?></pre>
    </section>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
