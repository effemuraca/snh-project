<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

$user = require_login();

// Get user content for dashboard.
function get_dashboard_data()
{
    global $user;
    try {
        $myLyrics = db_get_user_lyrics($user['id']);
        $myAudios = db_get_user_audios($user['id']);
        return [$myLyrics, $myAudios];
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error loading dashboard data.', [
            'user_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error loading dashboard data.', [
            'user_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    }
    return [[], []];
}

list($myLyrics, $myAudios) = get_dashboard_data();

$pageTitle = 'Dashboard';
include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>

<main class="layout">
    <section class="panel">
        <div class="panel-head">
            <h2>Your Lyrics</h2>
            <a class="button small" href="upload_lyric.php">Upload</a>
        </div>
        <ul class="item-list">
            <?php foreach ($myLyrics as $lyric): ?>
                <li>
                    <div>
                        <div class="item-title-row">
                            <strong><?php echo htmlspecialchars($lyric['title'] ?? '', ENT_QUOTES, 'UTF-8'); ?></strong>
                            <?php if ($lyric['is_premium']): ?><span class="tag">Premium</span><?php endif; ?>
                        </div>
                        <span>by <?php echo htmlspecialchars($user['username'] ?? '', ENT_QUOTES, 'UTF-8'); ?></span>
                    </div>
                    <a href="view_lyric.php?id=<?php echo (int)($lyric['id'] ?? 0); ?>">View</a>
                </li>
            <?php endforeach; ?>
            <?php if (!$myLyrics): ?>
                <li class="empty">No lyrics yet.</li>
            <?php endif; ?>
        </ul>
    </section>
    <section class="panel">
        <div class="panel-head">
            <h2>Your Audio Files</h2>
            <a class="button small" href="upload_audio.php">Upload</a>
        </div>
        <ul class="item-list">
            <?php foreach ($myAudios as $audio): ?>
                <li>
                    <div>
                        <div class="item-title-row">
                            <strong><?php echo htmlspecialchars($audio['title'] ?? '', ENT_QUOTES, 'UTF-8'); ?></strong>
                            <?php if ($audio['is_premium']): ?><span class="tag">Premium</span><?php endif; ?>
                        </div>
                        <span>by <?php echo htmlspecialchars($user['username'] ?? '', ENT_QUOTES, 'UTF-8'); ?></span>
                    </div>
                    <a href="download_audio.php?id=<?php echo (int)($audio['id'] ?? 0); ?>">Download</a>
                </li>
            <?php endforeach; ?>
            <?php if (!$myAudios): ?>
                <li class="empty">No audio uploads yet.</li>
            <?php endif; ?>
        </ul>
    </section>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
