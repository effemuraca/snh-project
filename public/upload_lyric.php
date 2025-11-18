<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $author = $_POST['author'];
    $title = $_POST['title'];
    $content = $_POST['content'];
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    $query = "INSERT INTO lyrics (user_id, author, title, content, is_premium, created_at) VALUES (" . $user['id'] . ", '" . $author . "', '" . $title . "', '" . $content . "', " . $isPremium . ", NOW())";
    if (mysqli_query($conn, $query)) {
        redirect_to('dashboard.php');
    } else {
        $error = 'Unable to save lyric.';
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
            <p class="error flash"><?php echo $error; ?></p>
        <?php endif; ?>
        <form method="POST" class="stack-form">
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
