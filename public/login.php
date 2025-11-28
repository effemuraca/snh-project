<?php
require __DIR__ . '/../app/bootstrap.php';
$error = '';
$authenticated = false;
// FIX: added sanitization and prepared statements to prevent SQL injection
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = sanitize_username($_POST['username'] ?? null);
    $password = sanitize_password_raw($_POST['password'] ?? null);
    if ($username && $password !== '') {
        $stmt = mysqli_prepare($conn, 'SELECT * FROM users WHERE username = ? AND password = ? LIMIT 1');
        if ($stmt) {
            mysqli_stmt_bind_param($stmt, 'ss', $username, $password);
            mysqli_stmt_execute($stmt);
            $result = mysqli_stmt_get_result($stmt);
            if ($result && mysqli_num_rows($result) === 1) {
                // FIX: added session_regenerate_id to prevent session fixation attacks
                session_regenerate_id(true);
                $_SESSION['user'] = mysqli_fetch_assoc($result);
                $authenticated = true;
                mysqli_stmt_close($stmt);
                redirect_to('dashboard.php');
            }
            mysqli_stmt_close($stmt);
        }
    }
    if (!$authenticated) {
        $error = GENERIC_ERROR_MESSAGE;
    }
}
$pageTitle = 'Login';
$bodyClass = 'auth-body';
$hideNav = true;
include __DIR__ . '/../partials/head.php';
?>
<main class="auth-shell">
    <div class="auth-card">
        <h1>Welcome back</h1>
        <?php if ($error): ?>
            <p class="error flash"><?php echo $error; ?></p>
        <?php endif; ?>
        <form method="POST" class="auth-form">
            <label>Username</label>
            <input type="text" name="username" required>
            <label>Password</label>
            <input type="password" name="password" required>
            <button type="submit">Login</button>
        </form>
        <div class="auth-links">
            <a href="register.php">Create account</a>
            <a href="forgot_password.php">Forgot password?</a>
        </div>
    </div>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
