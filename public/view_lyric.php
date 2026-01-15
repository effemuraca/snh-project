<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

$user = require_login();

function get_lyric_data() : array
{
    global $user;
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $id = sanitize_int_id($_GET['id'] ?? null);
    if (!$id) {
        security_log('warning', 'View attempt with invalid lyric id.', [
            'user_id' => $user['id'],
        ]);
        redirect_to('error.php');
    }

    try {
        $lyric = db_get_lyric_with_author($id);
        if (!$lyric) {
            // FIX: Use redirect instead of die to avoid leaking sensitive info
            security_log('warning', 'View attempt for missing lyric record.', [
                'user_id' => $user['id'],
                'lyric_id' => $id,
            ]);
            redirect_to('error.php');
        }

        if (!$user['is_admin'] && ($lyric['is_premium'] && !$user['is_premium']) && $lyric['user_id'] !== $user['id']) {
            // FIX: Use redirect instead of die to avoid leaking sensitive info
            security_log('warning', 'Blocked unauthorized premium lyric access.', [
                'user_id' => $user['id'],
                'lyric_id' => $lyric['id'],
            ]);
            redirect_to('error.php');
        }
        return $lyric;

    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during lyric view.', [
            'user_id' => $user['id'],
            'lyric_id' => $id,
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error during lyric view.', [
            'user_id' => $user['id'],
            'lyric_id' => $id,
            'error' => $e->getMessage(),
        ]);
    }
    redirect_to('error.php');
}

$lyric = get_lyric_data();
$safeTitle = htmlspecialchars($lyric['title'] ?? '', ENT_QUOTES, 'UTF-8');
$safeAuthor = htmlspecialchars($lyric['author'] ?? '', ENT_QUOTES, 'UTF-8');
$safeContent = nl2br(htmlspecialchars($lyric['content'] ?? '', ENT_QUOTES, 'UTF-8'));
$pageTitle = $safeTitle;
$bodyClass = 'form-body';

include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>

<main class="form-shell">
    <div class="form-card">
        <h1><?php echo $safeTitle; ?></h1>
        <p class="meta">Author: <?php echo $safeAuthor; ?></p>
        <?php if ($lyric['is_premium']): ?><p class="tag">Premium</p><?php endif; ?>
        <pre class="lyrics-block"><?php echo $safeContent; ?></pre>
    </div>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
