<?php
require __DIR__ . '/../app/bootstrap.php';
$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = $_POST['email'];
    $result = mysqli_query($conn, "SELECT * FROM users WHERE email = '" . $email . "' LIMIT 1");
    if ($result && mysqli_num_rows($result) === 1) {
        $user = mysqli_fetch_assoc($result);
        $token = bin2hex(random_bytes(16));
        mysqli_query($conn, "INSERT INTO password_reset_tokens (user_id, token, created_at) VALUES (" . $user['id'] . ", '" . $token . "', NOW())");
        send_reset_email($email, $token);
    }
    $message = 'If the email exists, a reset link has been sent.';
}
$pageTitle = 'Reset Password';
$bodyClass = 'auth-body';
$hideNav = true;
include __DIR__ . '/../partials/head.php';
?>
<main class="auth-shell">
    <div class="auth-card">
        <h1>Reset password</h1>
        <?php if ($message): ?>
            <p class="flash"><?php echo $message; ?></p>
        <?php endif; ?>
        <form method="POST" class="auth-form">
            <label>Email</label>
            <input type="email" name="email" required>
            <button type="submit">Send link</button>
        </form>
        <div class="auth-links">
            <a href="login.php">Back to login</a>
        </div>
    </div>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
