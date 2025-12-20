<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
// FIX: added sanitization and prepared statements to prevent SQL injection
$myLyrics = [];
$myAudios = [];

$lyricsStmt = null;
try {
    $lyricsStmt = mysqli_prepare($conn, 'SELECT * FROM lyrics WHERE user_id = ? ORDER BY created_at DESC');
    mysqli_stmt_bind_param($lyricsStmt, 'i', $user['id']);
    mysqli_stmt_execute($lyricsStmt);
    $lyricsResult = mysqli_stmt_get_result($lyricsStmt);
    while ($row = mysqli_fetch_assoc($lyricsResult)) {
        $myLyrics[] = $row;
    }
} catch (mysqli_sql_exception $e) {
    security_log('error', 'Error fetching lyrics for dashboard.', ['user_id' => $user['id']]);
} finally {
    if ($lyricsStmt) {
        mysqli_stmt_close($lyricsStmt);
    }
}

$audioStmt = null;
try {
    $audioStmt = mysqli_prepare($conn, 'SELECT * FROM audios WHERE user_id = ? ORDER BY created_at DESC');
    mysqli_stmt_bind_param($audioStmt, 'i', $user['id']);
    mysqli_stmt_execute($audioStmt);
    $audioResult = mysqli_stmt_get_result($audioStmt);
    while ($row = mysqli_fetch_assoc($audioResult)) {
        $myAudios[] = $row;
    }
} catch (mysqli_sql_exception $e) {
    security_log('error', 'Error fetching audios for dashboard.', ['user_id' => $user['id']]);
} finally {
    if ($audioStmt) {
        mysqli_stmt_close($audioStmt);
    }
}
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
                        <strong><?php echo $lyric['title']; ?></strong>
                        <span>by <?php echo $lyric['author']; ?></span>
                        <?php if ($lyric['is_premium']): ?><span class="tag">Premium</span><?php endif; ?>
                    </div>
                    <a href="view_lyric.php?id=<?php echo $lyric['id']; ?>">View</a>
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
                        <strong><?php echo $audio['title']; ?></strong>
                        <span>by <?php echo $audio['author']; ?></span>
                        <?php if ($audio['is_premium']): ?><span class="tag">Premium</span><?php endif; ?>
                    </div>
                    <a href="download_audio.php?id=<?php echo $audio['id']; ?>">Download</a>
                </li>
            <?php endforeach; ?>
            <?php if (!$myAudios): ?>
                <li class="empty">No audio uploads yet.</li>
            <?php endif; ?>
        </ul>
    </section>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
