<?php
require __DIR__ . '/../app/bootstrap.php';
$message = '';
$token = isset($_GET['token']) ? $_GET['token'] : '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['token'];
    $password = $_POST['password'];
    $result = mysqli_query($conn, "SELECT * FROM password_reset_tokens WHERE token = '" . $token . "' LIMIT 1");
    if ($result && mysqli_num_rows($result) === 1) {
        $row = mysqli_fetch_assoc($result);
        mysqli_query($conn, "UPDATE users SET password = '" . $password . "' WHERE id = " . $row['user_id']);
        mysqli_query($conn, "DELETE FROM password_reset_tokens WHERE id = " . $row['id']);
        redirect_to('login.php');
    } else {
        $message = 'Invalid token.';
    }
}
$pageTitle = 'Set New Password';
$bodyClass = 'auth-body';
$hideNav = true;
include __DIR__ . '/../partials/head.php';
?>
<main class="auth-shell">
    <div class="auth-card">
        <h1>Choose a new password</h1>
        <?php if ($message): ?>
            <p class="error flash"><?php echo $message; ?></p>
        <?php endif; ?>
        <form method="POST" class="auth-form">
            <input type="hidden" name="token" value="<?php echo $token; ?>">
            <label>New Password</label>
            <input type="password" name="password" required>
            <button type="submit">Save password</button>
        </form>
    </div>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
