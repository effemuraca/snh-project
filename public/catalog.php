<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
$lyricsCondition = $user['is_premium'] == 1 ? '' : "WHERE (lyrics.is_premium = 0 OR lyrics.user_id = " . $user['id'] . ")";
$audiosCondition = $user['is_premium'] == 1 ? '' : "WHERE (audios.is_premium = 0 OR audios.user_id = " . $user['id'] . ")";
$lyricsResult = mysqli_query($conn, "SELECT lyrics.*, users.username FROM lyrics JOIN users ON lyrics.user_id = users.id " . $lyricsCondition . " ORDER BY lyrics.created_at DESC");
$audiosResult = mysqli_query($conn, "SELECT audios.*, users.username FROM audios JOIN users ON audios.user_id = users.id " . $audiosCondition . " ORDER BY audios.created_at DESC");
$lyrics = [];
$audios = [];
if ($lyricsResult) {
    while ($row = mysqli_fetch_assoc($lyricsResult)) {
        $lyrics[] = $row;
    }
}
if ($audiosResult) {
    while ($row = mysqli_fetch_assoc($audiosResult)) {
        $audios[] = $row;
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
