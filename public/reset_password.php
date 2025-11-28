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
        // FIX: added secure_session_destroy to log out any existing sessions
        secure_session_destroy();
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
        <!-- FIX: Added front-end validation to ensure passwords have a strong format and match -->
        <form method="POST" class="auth-form" id="resetPasswordForm">
            <input type="hidden" name="token" value="<?php echo $token; ?>">
            <label>New Password</label>
            <p class="form-hint">Must be at least 10 characters and include one uppercase letter, one number, and one special character.</p>
            <input type="password"
                   name="password"
                   id="resetPassword"
                   pattern="(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}"
                   title="At least 10 chars with 1 uppercase, 1 number, 1 special character"
                   required>
            <label>Confirm New Password</label>
            <input type="password" name="password_confirm" id="resetPasswordConfirm" required>
            <button type="submit">Save password</button>
        </form>
    </div>
</main>
<script>
(function () {
    var form = document.getElementById('resetPasswordForm');
    if (!form) { return; }
    var password = document.getElementById('resetPassword');
    var confirm = document.getElementById('resetPasswordConfirm');

    function validateMatch() {
        if (confirm.value && password.value !== confirm.value) {
            confirm.setCustomValidity('Passwords must match.');
        } else {
            confirm.setCustomValidity('');
        }
    }

    password.addEventListener('input', validateMatch);
    confirm.addEventListener('input', validateMatch);
    form.addEventListener('submit', validateMatch);
})();
</script>
<?php include __DIR__ . '/../partials/footer.php'; ?>
