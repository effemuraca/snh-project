<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

$user = require_login();

// Get viewable catalog content.
function get_catalog_data()
{
    global $user;
    try {
        $lyrics = db_get_lyrics($user['id'], $user['is_premium'], $user['is_admin']);
        $audios = db_get_audios($user['id'], $user['is_premium'], $user['is_admin']);
        return [$lyrics, $audios];
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error loading catalog data.', [
            'user_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error loading catalog data.', [
            'user_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    }
    return [[], []];
}

list($lyrics, $audios) = get_catalog_data();

$pageTitle = 'Catalog';
include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>

<main class="layout split">
    <section class="panel">
        <h1>Lyrics</h1>
        <ul class="item-list">
            <?php foreach ($lyrics as $row): ?>
                <li>
                    <div>
                        <div class="item-title-row">
                            <strong><?php echo htmlspecialchars($row['title'] ?? '', ENT_QUOTES, 'UTF-8'); ?></strong>
                            <?php if ($row['is_premium']): ?><span class="tag">Premium</span><?php endif; ?>
                        </div>
                        <span>by <?php echo htmlspecialchars($row['author'] ?? '', ENT_QUOTES, 'UTF-8'); ?></span>
                    </div>
                    <a href="view_lyric.php?id=<?php echo (int)($row['id'] ?? 0); ?>">View</a>
                </li>
            <?php endforeach; ?>
            <?php if (!$lyrics): ?>
                <li class="empty">No lyrics yet.</li>
            <?php endif; ?>
        </ul>
    </section>
    <section class="panel">
        <h1>Audio Files</h1>
        <ul class="item-list">
            <?php foreach ($audios as $row): ?>
                <li>
                    <div>
                        <div class="item-title-row">
                            <strong><?php echo htmlspecialchars($row['title'] ?? '', ENT_QUOTES, 'UTF-8'); ?></strong>
                            <?php if ($row['is_premium']): ?><span class="tag">Premium</span><?php endif; ?>
                        </div>
                        <span>by <?php echo htmlspecialchars($row['author'] ?? '', ENT_QUOTES, 'UTF-8'); ?></span>
                    </div>
                    <a href="download_audio.php?id=<?php echo (int)($row['id'] ?? 0); ?>">Download</a>
                </li>
            <?php endforeach; ?>
            <?php if (!$audios): ?>
                <li class="empty">No audio files yet.</li>
            <?php endif; ?>
        </ul>
    </section>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
