<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
$user = current_user();
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $author = $_POST['author'];
    $title = $_POST['title'];
    $isPremium = isset($_POST['is_premium']) ? 1 : 0;
    if (isset($_FILES['audio']) && $_FILES['audio']['tmp_name']) {
        if (!is_dir(UPLOAD_DIR)) {
            mkdir(UPLOAD_DIR, 0777, true);
        }
        $filename = time() . '_' . $_FILES['audio']['name'];
        $destination = UPLOAD_DIR . $filename;
        move_uploaded_file($_FILES['audio']['tmp_name'], $destination);
        $relativePath = UPLOAD_RELATIVE_PATH . $filename;
        $query = "INSERT INTO audios (user_id, author, title, file_path, is_premium, created_at) VALUES (" . $user['id'] . ", '" . $author . "', '" . $title . "', '" . $relativePath . "', " . $isPremium . ", NOW())";
        if (mysqli_query($conn, $query)) {
            redirect_to('dashboard.php');
        } else {
            $error = 'Unable to save audio.';
        }
    } else {
        $error = 'Please select a file.';
    }
}
$pageTitle = 'Upload Audio';
include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>
<main class="layout narrow">
    <section class="panel">
        <h1>Upload MP3</h1>
        <?php if ($error): ?>
            <p class="error flash"><?php echo $error; ?></p>
        <?php endif; ?>
        <form method="POST" enctype="multipart/form-data" class="stack-form">
            <label>Author</label>
            <input type="text" name="author" required>
            <label>Title</label>
            <input type="text" name="title" required>
            <label>Audio File (MP3)</label>
            <input type="file" name="audio" accept="audio/mpeg">
            <label class="checkbox">
                <input type="checkbox" name="is_premium"> Premium content
            </label>
            <button type="submit">Upload Audio</button>
        </form>
    </section>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
