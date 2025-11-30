<?php
require __DIR__ . '/../app/bootstrap.php';
$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawUsername = filter_input(INPUT_POST, 'username', FILTER_SANITIZE_FULL_SPECIAL_CHARS) ?? '';
    $rawEmail = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL) ?? '';
    $rawPassword = filter_input(INPUT_POST, 'password') ?? '';
    $rawPasswordConfirm = filter_input(INPUT_POST, 'password_confirm') ?? '';
    $attackDetected = log_if_attack_pattern($rawUsername, 'username', 'register')
        || log_if_attack_pattern($rawEmail, 'email', 'register')
        || log_if_attack_pattern($rawPassword, 'password', 'register');

    $username = $attackDetected ? null : (preg_match('/^[A-Za-z0-9_\-]{3,50}$/', trim($rawUsername)) ? trim($rawUsername) : null);
    $email = $attackDetected ? null : filter_var(trim($rawEmail), FILTER_VALIDATE_EMAIL);
    $password = $attackDetected ? '' : trim($rawPassword);
    $passwordConfirm = $attackDetected ? '' : trim($rawPasswordConfirm);
    $hasError = false;

    if ($attackDetected || !$username || !$email || $password === '' || $passwordConfirm === '') {
        $hasError = true;
        $message = 'All fields are required.';
    } elseif ($password !== $passwordConfirm) {
        $hasError = true;
        $message = 'Passwords do not match.';
    }

    // FIX: added hashing of passwords using Argon2id
    if (!$hasError) {
        try {
            $hashedPassword = hash_password_secure($password);
        } catch (RuntimeException $exception) {
            $hasError = true;
            security_log('error', 'Password hashing failed during registration.', [
                'username_attempt' => $username,
            ]);
        }
    }

    if (!$hasError) {
        // Verify username and email uniqueness
        $stmtCheck = mysqli_prepare($conn, 'SELECT id FROM users WHERE username = ? OR email = ? LIMIT 1');
        if ($stmtCheck) {
            mysqli_stmt_bind_param($stmtCheck, 'ss', $username, $email);
            mysqli_stmt_execute($stmtCheck);
            mysqli_stmt_store_result($stmtCheck);
            if (mysqli_stmt_num_rows($stmtCheck) > 0) {
                // Username or email already exists
                $hasError = true;
                $message = 'Username or email already registered.';
                security_log('warning', 'Registration attempt with existing username or email.', [
                    'username_attempt' => $username,
                    'email_attempt' => $email,
                ]);
            }
            mysqli_stmt_close($stmtCheck);
        }
    }

    if (!$hasError) {
        $stmt = mysqli_prepare($conn, 'INSERT INTO users (username, email, password, is_premium, is_admin) VALUES (?, ?, ?, 0, 0)');
        if ($stmt) {
            mysqli_stmt_bind_param($stmt, 'sss', $username, $email, $hashedPassword);
            if (mysqli_stmt_execute($stmt)) {
                security_log('info', 'New user registration completed.', [
                    'user' => $username,
                    'email' => $email,
                ]);
                mysqli_stmt_close($stmt);
                redirect_to('login.php');
            }
            mysqli_stmt_close($stmt);
        }
        $hasError = true;
    }

    if ($hasError) {
        $attemptedUser = $username ?? trim((string)$rawUsername) ?: 'invalid';
        security_log('warning', 'User registration failed.', [
            'username_attempt' => $attemptedUser,
            'email' => $email ?? ($rawEmail ? trim($rawEmail) : 'missing'),
        ]);
        if (!$message) {
            $message = 'Registration failed. Please try again.';
        }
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
