<?php
require __DIR__ . '/../app/bootstrap.php';

define('MAX_FAILED_ATTEMPTS_LOGIN', 3);
define('FAILED_ATTEMPTS_WINDOW', 10);
define('LOCK_ACCOUNT_DURATION', 30*60);

$error = '';
$authenticated = false;
$username = null;
$attackDetected = false;

// FIX: gestione errori e logica
function authenticate(string $rawUsername, string $rawPassword): array|string {
    //non so se legge $conn da qui dentro, capire
    $username = preg_match('/^[A-Za-z0-9_\-]{3,50}$/', trim($rawUsername))
        ? trim($rawUsername)
        : null;

    $password = trim($rawPassword);

    if (!$username || $password === '') {
        return 'All fields are required.';
    }

    $stmt = mysqli_prepare($conn, 'SELECT * FROM users WHERE username = ? LIMIT 1');
    if (!$stmt) {
        return 'Login Failed';
    }

    mysqli_stmt_bind_param($stmt, 's', $username);
    mysqli_stmt_execute($stmt);

    $result = mysqli_stmt_get_result($stmt);
    if (!$result || mysqli_num_rows($result) !== 1) {
        mysqli_stmt_close($stmt);
        return 'Incorrect username or password.';
    }

    $user = mysqli_fetch_assoc($result);
    mysqli_stmt_close($stmt);
    // FIX: check locked account and failed login logic
    if (!empty($user['locked_until']) && strtotime($user['locked_until']) > time()) {
        return 'Login Failed';
    }

    try {
        if (
            empty($user['password']) ||
            !verify_password_secure($password, $user['password'])
        ) {
            $stmt = mysqli_prepare($conn, "SELECT COUNT(*) AS failed_attempts 
                                           FROM failed_login 
                                           WHERE user_id = ? AND 
                                                 occurred_at > DATE_SUB(NOW(), INTERVAL ".FAILED_ATTEMPTS_WINDOW." MINUTE)"
                                   );
            if ($stmt === false) {
                return 'Incorrect username or password.';
            }
            mysqli_stmt_bind_param($stmt, 'i', $user['id']);
            mysqli_stmt_execute($stmt);
            mysqli_stmt_bind_result($stmt, $failed_attempts);
            mysqli_stmt_fetch($stmt);

            if ($failed_attempts + 1 >= MAX_FAILED_ATTEMPTS_LOGIN) {
                mysqli_stmt_close($stmt);
                $stmt = mysqli_prepare($conn, "UPDATE users 
                                               SET locked_until = ? 
                                               WHERE id = ?"
                                      );
                if ($stmt === false) {
                    return 'Incorrect username or password.';
                }
                $user['locked_until'] = date("Y-m-d H:i:s", time() + LOCK_ACCOUNT_DURATION);
                mysqli_stmt_bind_param($stmt, 'si', $user['locked_until'], $user['id']);
                if (!mysqli_stmt_execute($stmt)) {
                    mysqli_stmt_close($stmt); 
                    return 'Incorrect username or password.';
                }
            }
            mysqli_stmt_close($stmt);

            $stmt = mysqli_prepare($conn, 'INSERT INTO failed_login (user_id)
                                           VALUES (?)');
            if ($stmt === false) {
                return 'Incorrect username or password.';
            }
            mysqli_stmt_bind_param($stmt, 'i', $user['id']);
            mysqli_stmt_execute($stmt);
            mysqli_stmt_close($stmt);
            return 'Incorrect username or password.';
        }
    } catch (RuntimeException) {
        security_log('error', 'Password verification failed.', ['user' => $username]);
        return 'Login Failed';
    }

    // return $user['id'];
    return $user;
}

// FIX: added sanitization and prepared statements to prevent SQL injection
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $rawUsername = filter_input(INPUT_POST, 'username', FILTER_SANITIZE_FULL_SPECIAL_CHARS) ?? '';
    $rawPassword = filter_input(INPUT_POST, 'password') ?? '';
    $attackDetected = log_if_attack_pattern($rawUsername, 'username', 'login')
        || log_if_attack_pattern($rawPassword, 'password', 'login');

    if (!$attackDetected) {
        /*$username = preg_match('/^[A-Za-z0-9_\-]{3,50}$/', trim($rawUsername)) ? trim($rawUsername) : null;
        $password = trim($rawPassword);
        if (!$username || $password === '') {
            $error = 'All fields are required.';
        } else {
            $stmt = mysqli_prepare($conn, 'SELECT * FROM users WHERE username = ? LIMIT 1');
            if ($stmt) {
                mysqli_stmt_bind_param($stmt, 's', $username);
                mysqli_stmt_execute($stmt);
                $result = mysqli_stmt_get_result($stmt);
                if ($result && mysqli_num_rows($result) === 1) {
                    $userRow = mysqli_fetch_assoc($result);
                    // FIX: check locked account
                    if (strtotime($userRow['locked_until']) > time()) {
                        $error = 'Login Failed';
                    } else {
                        $storedPassword = $userRow['password'] ?? '';
                        $passwordMatches = false;
                        // FIX: added password verification using Argon2id
                        if ($storedPassword !== '') {
                            try {
                                $passwordMatches = verify_password_secure($password, $storedPassword);
                            } catch (RuntimeException $exception) {
                                security_log('error', 'Password verification failed.', ['user' => $username]);
                            }
                        }
                        if ($passwordMatches) {
                            // FIX: added session_regenerate_id to prevent session fixation attacks
                            session_regenerate_id(true);
                            $_SESSION['user'] = $userRow;
                            $authenticated = true;
                            security_log('info', 'User logged in.', ['user' => $username]);
                            mysqli_stmt_close($stmt);
                            redirect_to('dashboard.php');
                        } else {
                            $error = 'Incorrect username or password.';
                        }
                    }
                } else {
                    $error = 'Incorrect username or password.';
                }
                mysqli_stmt_close($stmt);
            }
        }*/
        $result = authenticate($conn, $rawUsername, $rawPassword);

        if (is_string($result)) {
            $error = $result;
        } else {
            // FIX: added session_regenerate_id to prevent session fixation attacks
            session_regenerate_id(true);
            $_SESSION['user'] = $result;
            security_log('info', 'User logged in.', ['user' => $result['username']]);
            // $authenticated = true; inutile
            redirect_to('dashboard.php');
            exit;
        }
    }

    if (!$authenticated) {
        if (!$attackDetected) {
            $attemptedUser = $username ?? trim((string)$rawUsername) ?: 'missing';
            security_log('warning', 'Failed login attempt.', ['username_attempt' => $attemptedUser]);
        }
        if (!$error) {
            $error = 'Login failed. Please try again.';
        }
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
