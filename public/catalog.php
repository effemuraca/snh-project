<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
// FIX: added sanitization and prepared statements to prevent SQL injection
$lyrics = [];
$audios = [];

$lyricsStmt = null;
try {
    if ($user['is_premium'] == 1) {
        $lyricsStmt = mysqli_prepare($conn, 'SELECT lyrics.*, users.username FROM lyrics JOIN users ON lyrics.user_id = users.id ORDER BY lyrics.created_at DESC');
        mysqli_stmt_execute($lyricsStmt);
        $lyricsResult = mysqli_stmt_get_result($lyricsStmt);
    } else {
        $lyricsStmt = mysqli_prepare($conn, 'SELECT lyrics.*, users.username FROM lyrics JOIN users ON lyrics.user_id = users.id WHERE (lyrics.is_premium = 0 OR lyrics.user_id = ?) ORDER BY lyrics.created_at DESC');
        mysqli_stmt_bind_param($lyricsStmt, 'i', $user['id']);
        mysqli_stmt_execute($lyricsStmt);
        $lyricsResult = mysqli_stmt_get_result($lyricsStmt);
    }
    while ($row = mysqli_fetch_assoc($lyricsResult)) {
        $lyrics[] = $row;
    }
} catch (mysqli_sql_exception $e) {
    security_log('error', 'Error fetching lyrics for catalog.');
} finally {
    if ($lyricsStmt) {
        mysqli_stmt_close($lyricsStmt);
    }
}

$audiosStmt = null;
try {
    if ($user['is_premium'] == 1) {
        $audiosStmt = mysqli_prepare($conn, 'SELECT audios.*, users.username FROM audios JOIN users ON audios.user_id = users.id ORDER BY audios.created_at DESC');
        mysqli_stmt_execute($audiosStmt);
        $audiosResult = mysqli_stmt_get_result($audiosStmt);
    } else {
        $audiosStmt = mysqli_prepare($conn, 'SELECT audios.*, users.username FROM audios JOIN users ON audios.user_id = users.id WHERE (audios.is_premium = 0 OR audios.user_id = ?) ORDER BY audios.created_at DESC');
        mysqli_stmt_bind_param($audiosStmt, 'i', $user['id']);
        mysqli_stmt_execute($audiosStmt);
        $audiosResult = mysqli_stmt_get_result($audiosStmt);
    }
    while ($row = mysqli_fetch_assoc($audiosResult)) {
        $audios[] = $row;
    }
} catch (mysqli_sql_exception $e) {
    security_log('error', 'Error fetching audios for catalog.');
} finally {
    if ($audiosStmt) {
        mysqli_stmt_close($audiosStmt);
    }
}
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
                        <strong><?php echo $row['title']; ?></strong>
                        <span>by <?php echo $row['author']; ?> (<?php echo $row['username']; ?>)</span>
                        <?php if ($row['is_premium']): ?><span class="tag">Premium</span><?php endif; ?>
                    </div>
                    <a href="view_lyric.php?id=<?php echo $row['id']; ?>">View</a>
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
                        <strong><?php echo $row['title']; ?></strong>
                        <span>by <?php echo $row['author']; ?> (<?php echo $row['username']; ?>)</span>
                        <?php if ($row['is_premium']): ?><span class="tag">Premium</span><?php endif; ?>
                    </div>
                    <a href="download_audio.php?id=<?php echo $row['id']; ?>">Download</a>
                </li>
            <?php endforeach; ?>
            <?php if (!$audios): ?>
                <li class="empty">No audio files yet.</li>
            <?php endif; ?>
        </ul>
    </section>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
