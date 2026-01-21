<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

$user = require_login();

// Update user's username.
function change_username() : array
{
    global $user;
    
    $newUsername = sanitize_string($_POST['username'] ?? '', 'username');
    if (empty($newUsername)) {
        return ['type' => 'error', 'text' => 'Username cannot be empty.'];
    } else if ($newUsername === $user['username']) {
        return ['type' => 'info', 'text' => 'You selected no changes.'];
    }

    try {
        try {
            if (!db_update_user_username($user['id'], $newUsername)) {
                throw new InternalException('error', 'Failed to update username during profile update.', [
                    'user_id' => $user['id'],
                    'new_username' => $newUsername,
                ]);
            }
        } catch (mysqli_sql_exception $e) {
            if ($e->getCode() !== 1062) {
                throw $e;
            }
            security_log('warning', 'Attempted change of username to already existing one.', [
                'user_id' => $user['id'],
                'new_username' => $newUsername,
            ]);
            return ['type' => 'error', 'text' => 'Username already taken.'];
        }
        
        $_SESSION['user']['username'] = $newUsername;
        security_log('info', 'User updated his username successfully.', [
            'user_id' => $user['id'],
            'new_username' => $newUsername,
        ]);
        return ['type' => 'success', 'text' => 'Username updated correctly.'];

    } catch (InternalException $e) {
        security_log($e->getLogType(), $e->getLogMessage(), $e->getLogContext());
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during username update.', [
            'user_id' => $user['id'],
            'new_username' => $newUsername,
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error during username update.', [
            'user_id' => $user['id'],
            'new_username' => $newUsername,
            'error' => $e->getMessage(),
        ]);
    }
    return ['type' => 'error', 'text' => 'Something went wrong.'];
}

// Change user password.
function change_password()
{
    global $user;

    $oldPassword = sanitize_string($_POST['old_password'] ?? '', 'password');
    $newPassword = sanitize_string($_POST['password'] ?? '', 'password');
    $confirmPassword = sanitize_string($_POST['confirm_password'] ?? '', 'password');
    
    if (empty($oldPassword) || empty($newPassword) || empty($confirmPassword)) {
        return ['type' => 'error', 'text' => 'All password fields are required.'];
    } else if ($newPassword === $oldPassword) {
        return ['type' => 'error', 'text' => 'New password must be different from previous one.'];
    } else if ($newPassword !== $confirmPassword) {
        return ['type' => 'error', 'text' => 'Passwords do not match.'];
    } else if (!is_password_strong($newPassword)) {
        return ['type' => 'error', 'text' => 'Password must be at least 10 characters long and include at least one uppercase letter, one number, and one special character.'];
    }

    try {
        $u = db_get_verified_user_by_email($user['email']);
        if (empty($u)) {
            throw new InternalException('error', 'Could not retrieve user data during password change.', [
                'user_id' => $user['id'],
                'email' => $user['email'],
            ]);
        }

        if (!empty($u['locked_pwd_until']) && strtotime($u['locked_pwd_until']) > time()) {
            security_log('warning', 'Locked user on password change tried to change his password.', [
                'user_id' => $user['id'],
                'email' => $user['email'],
            ]);
            return ['type' => 'error', 'text' => 'Invalid credentials or too many failed attempts.'];
        }

        if (empty($u['password']) || !verify_password_secure($oldPassword, $u['password'])) {
            security_log('warning', 'User failed to change his password: incorrect old password.', [
                'user_id' => $user['id'],
                'email' => $user['email'],
            ]);

            if (!db_record_failed_pwd_change($user['id'])) {
                throw new InternalException('error', 'Could not record failed password change attempt.', [
                    'user_id' => $user['id'],
                    'email' => $user['email'],
                ]);
            }

            $failed_attempts = db_count_failed_pwd_change($user['id'], FAILED_ATTEMPTS_WINDOW);
            if(!is_int($failed_attempts) || $failed_attempts < 0) {
                throw new InternalException('error', 'Could not retrieve user password change failed attempts.', [
                    'user_id' => $user['id'],
                    'email' => $user['email'],
                ]);
            }

            if ($failed_attempts >= MAX_FAILED_ATTEMPTS_PWD_CHANGE) {
                $lockUntil = date("Y-m-d H:i:s", time() + LOCK_ACCOUNT_DURATION);
                if (!db_lock_user_pwd($user['id'], $lockUntil)) {
                    throw new InternalException('error', 'Could not update user lock status during failed password change.', [
                        'user_id' => $user['id'],
                        'email' => $user['email'],
                    ]);
                }

                security_log('warning', 'User password change locked for too many attempts.', [
                    'user_id' => $user['id'],
                    'email' => $user['email'],
                ]);
                
                if (!send_email($user['email'], 'PwdChangeLock', null)) {
                    security_log('error', 'Failed to send password change lock email during password change.', [
                        'user_id' => $user['id'],
                        'email' => $user['email'],
                    ]);
                }
            }
            
            return ['type' => 'error', 'text' => 'Invalid credentials or too many failed attempts.'];
        }

        try {
            $hashedPassword = hash_password_secure($newPassword);
        } catch (RuntimeException $exception) {
            throw new InternalException('error', 'Password hashing failed during password change.', [
                'user_id' => $user['id'],
                'email' => $user['email'],
            ]);
        }

        if (!db_update_user_password($user['id'], $hashedPassword)) {
            throw new InternalException('error', 'Failed to update password during profile update.', [
                'user_id' => $user['id'],
                'email' => $user['email'],
            ]);
        }

        db_delete_failed_pwd_change($user['id']);

        if (!send_email($user['email'], 'PwdChange', null)) {
            security_log('error', 'Failed to send password change confirmation email during password change.', [
                'user_id' => $user['id'],
                'email' => $user['email'],
            ]);
        }

        security_log('info', 'User updated his password successfully.', [
            'user_id' => $user['id'],
            'email' => $user['email'],
        ]);
        return ['type' => 'success', 'text' => 'Password updated correctly.'];

    } catch (InternalException $e) {
        security_log($e->getLogType(), $e->getLogMessage(), $e->getLogContext());
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during password change.', [
            'user_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error during password change.', [
            'user_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    }
    return ['type' => 'error', 'text' => 'Something went wrong.'];
}

// Route the profile form to the right handler.
function evaluate_request() : array
{
    if (isset($_POST['change_username'])) {
        return change_username();
    } else if (isset($_POST['change_password'])) {
        return change_password();
    } else {
        return ['type' => 'info', 'text' => 'You selected no changes.'];
    }
}

$message = null;
// Guard updates behind CSRF and POST.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Profile update blocked due to invalid CSRF token.', [
            'user_id' => $user['id'],
        ]);
        $message = ['type' => 'error', 'text' => 'Invalid request. Please try again.'];
    } else {
        $message = evaluate_request();
    }
}

$pageTitle = 'My Profile';
$bodyClass = 'form-body';
include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>

<main class="form-shell">
    <div class="form-card">
        <h1>My Profile</h1>

        <?php include __DIR__ . '/../partials/message.php'; ?>

        <?php if (!empty($user['is_admin'])): ?>
            <div class="mb-1">
                <p><strong>Admin Account</strong></p>
            </div>
        <?php elseif (!empty($user['is_premium'])): ?>
            <div class="mb-1">
                <p><strong>Premium Account</strong></p>
            </div>
        <?php endif; ?>

        <form action="profile.php" method="POST" class="stack-form">
            <?php add_anti_csrf_token_field(); ?>
            <label for="email">Email (Read-only)</label>
            <input type="email" id="email" value="<?php echo htmlspecialchars($user['email']); ?>" disabled>
            <label for="username">Username</label>
            <input type="text"
                   name="username"
                   id="username"
                   pattern=".{3,32}"
                   title="Username must be between 3 and 32 characters."
                   value="<?php echo htmlspecialchars($user['username']); ?>"
                   required>
            <button type="submit" name="change_username">Change Username</button>
        </form>
        <br>
        <br>
        <form action="profile.php" method="POST" class="stack-form mt-2">
            <?php add_anti_csrf_token_field(); ?>
            <label for="old_password">Current Password</label>
            <input type="password" name="old_password" id="old_password" autocomplete="current-password" required>
            <label for="password">New Password</label>
            <input type="password"
                   name="password"
                   id="password"
                   pattern="(?=.*[A-Z])(?=.*[a-z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}"
                   title="At least 10 chars with 1 lowercase, 1 uppercase, 1 number, 1 special character"
                   autocomplete="new-password"
                   required>
            <label for="confirm_password">Confirm New Password</label>
            <input type="password" name="confirm_password" id="confirm_password" autocomplete="new-password" required>
            <button type="submit" name="change_password">Change Password</button>
        </form>
    </div>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
