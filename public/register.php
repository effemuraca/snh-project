<?php
require __DIR__ . '/../app/bootstrap.php';
$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $username = sanitize_username($_POST['username'] ?? null);
    $email = sanitize_email_address($_POST['email'] ?? null);
    $password = sanitize_password_raw($_POST['password'] ?? null);
    $passwordConfirm = sanitize_password_raw($_POST['password_confirm'] ?? null);
    $hasError = false;

    if (!$username || !$email || $password === '' || $passwordConfirm === '' || $password !== $passwordConfirm) {
        $hasError = true;
    }

    if (!$hasError) {
        $stmt = mysqli_prepare($conn, 'INSERT INTO users (username, email, password, is_premium, is_admin) VALUES (?, ?, ?, 0, 0)');
        if ($stmt) {
            mysqli_stmt_bind_param($stmt, 'sss', $username, $email, $password);
            if (mysqli_stmt_execute($stmt)) {
                mysqli_stmt_close($stmt);
                redirect_to('login.php');
            }
            mysqli_stmt_close($stmt);
        }
        $hasError = true;
    }

    if ($hasError) {
        $message = GENERIC_ERROR_MESSAGE;
    }
}
$pageTitle = 'Register';
$bodyClass = 'auth-body';
$hideNav = true;
include __DIR__ . '/../partials/head.php';
?>
<main class="auth-shell">
    <div class="auth-card">
        <h1>Create account</h1>
        <?php if ($message): ?>
            <p class="error flash"><?php echo $message; ?></p>
        <?php endif; ?>
        <!-- FIX: Added front-end validation to ensure passwords have a strong format and match -->
        <form method="POST" class="auth-form" id="registerForm">
            <label>Username</label>
            <input type="text" name="username" required>
            <label>Email</label>
            <input type="email" name="email" required>
            <label>Password</label>
            <p class="form-hint">Must be at least 10 characters and include one uppercase letter, one number, and one special character.</p>
            <input type="password"
                   name="password"
                   id="registerPassword"
                   pattern="(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}"
                   title="At least 10 chars with 1 uppercase, 1 number, 1 special character"
                   required>
            <label>Confirm Password</label>
            <input type="password" name="password_confirm" id="registerPasswordConfirm" required>
            <button type="submit">Register</button>
        </form>
        <div class="auth-links">
            <a href="login.php">Back to login</a>
        </div>
    </div>
</main>
<script>
(function () {
    var form = document.getElementById('registerForm');
    if (!form) { return; }
    var password = document.getElementById('registerPassword');
    var confirm = document.getElementById('registerPasswordConfirm');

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
