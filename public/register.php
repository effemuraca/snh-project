<?php
require __DIR__ . '/../app/bootstrap.php';
$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawUsername = filter_input(INPUT_POST, 'username', FILTER_UNSAFE_RAW) ?? '';
    $rawEmail = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL) ?? '';
    $rawPassword = filter_input(INPUT_POST, 'password') ?? '';
    $rawPasswordConfirm = filter_input(INPUT_POST, 'password_confirm') ?? '';

    $username = preg_match('/^[A-Za-z0-9_\-]{3,50}$/', trim($rawUsername)) ? trim($rawUsername) : null;
    $email = filter_var(trim($rawEmail), FILTER_VALIDATE_EMAIL);
    $password = trim($rawPassword);
    $passwordConfirm = trim($rawPasswordConfirm);
    $hasError = false;

    if (!$username || !$email || $password === '' || $passwordConfirm === '') {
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
        // Verify email uniqueness
        $stmtEmail = mysqli_prepare($conn, 'SELECT id FROM users WHERE email = ? LIMIT 1');
        if ($stmtEmail) {
            mysqli_stmt_bind_param($stmtEmail, 's', $email);
            mysqli_stmt_execute($stmtEmail);
            mysqli_stmt_store_result($stmtEmail);
            if (mysqli_stmt_num_rows($stmtEmail) > 0) {
                // Email already exists
                $hasError = true;
                $message = 'A confirmation email has been sent to your email address.';
                security_log('warning', 'Registration attempt with existing email.', [
                    'email_attempt' => $email,
                ]);
            }
            mysqli_stmt_close($stmtEmail);
        }
    }
    
    if (!$hasError) {
        // Verify username uniqueness
        $stmtUsername = mysqli_prepare($conn, 'SELECT id FROM users WHERE username = ? LIMIT 1');
        if ($stmtUsername) {
            mysqli_stmt_bind_param($stmtUsername, 's', $username);
            mysqli_stmt_execute($stmtUsername);
            mysqli_stmt_store_result($stmtUsername);
            if (mysqli_stmt_num_rows($stmtUsername) > 0) {
                // Username already exists
                $hasError = true;
                $message = 'Username already exists.';
                // INUTILE
                security_log('warning', 'Registration attempt with existing username.', [
                    'username_attempt' => $username,
                    'email_used' => $email,
                ]);
            }
            mysqli_stmt_close($stmtUsername);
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
            <p class="form-hint"> Must be between 3 and 50 characters, included.</p>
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
