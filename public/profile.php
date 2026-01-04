<?php
require_once __DIR__ . '/../app/bootstrap.php';
$user = require_login();
$error = '';
$success = '';

function update_profile(array $user, ?string $rawUsername, ?string $rawOldPassword, ?string $rawPassword, ?string $rawConfirmPassword): string {
    $newUsername = sanitize_string($rawUsername, 'username');
    $oldPassword = sanitize_string($rawOldPassword, 'password');
    $newPassword = sanitize_string($rawPassword, 'password');
    $confirmPassword = sanitize_string($rawConfirmPassword, 'password');

    $updates = [];
    $types = '';
    $params = [];

    // Validate Username
    if ($newUsername && $newUsername !== $user['username']) {
        try {
            // Check if username exists
            if (db_check_username_exists_exclude_user($newUsername, $user['id'])) {
                security_log('warning', 'Attempted change of username to already existing one.', ['user_id' => $user['id']]);
                return 'Username already taken.';
            }
            $updates[] = 'username = ?';
            $types .= 's';
            $params[] = $newUsername;
        } catch (mysqli_sql_exception $e) {
            security_log('error', 'Database error checking username uniqueness.', ['user_id' => $user['id']]);
            return 'Something went wrong.';
        }
    }

    // Validate Password
    if (!empty($newPassword) || !empty($oldPassword)) {
        if ($newPassword === $oldPassword) {
            return 'New password must be different from previous one.';
        }
        if ($newPassword !== $confirmPassword) {
            return 'Passwords do not match.';
        }
        if (!is_password_strong($newPassword)) {
            return 'Password must be at least 10 characters long and include at least one uppercase letter, one number, and one special character.';
        }

        try {
            $user = db_get_verified_user_by_email($user['email']);
            if (empty($user)) {
                return 'Something went wrong.';
            }

            if (!empty($user['locked_pwd_until']) && strtotime($user['locked_pwd_until']) > time()) {
                security_log('warning', 'Locked user on password change tried to change his password.', [
                    'user_id' => $user['id'],
                    'email' => $user['email'],
                ]);
                return 'Invalid credentials or too many failed attempts.';
            }

            // Check old password
            if (empty($user['password']) || !verify_password_secure($oldPassword, $user['password'])) {
                security_log('warning', 'User failed to change his password: incorrect old password.', [
                    'user_id' => $user['id'],
                    'email' => $user['email'],
                ]);

                if (!db_record_failed_pwd_change($user['id'])) {
                    security_log('error', 'Could not insert user password change failed attempt.', [
                        'user_id' => $user['id'],
                        'email' => $user['email'],
                    ]);
                    return 'Invalid credentials or too many failed attempts.';
                }

                // Check failed attempts
                $failed_attempts = db_count_failed_pwd_change($user['id'], FAILED_ATTEMPTS_WINDOW);

                if(!is_int($failed_attempts) || $failed_attempts < 0) {
                    security_log('error', 'Could not retrieve user password change failed attempts.', [
                            'user_id' => $user['id'],
                            'email' => $user['email'],
                        ]);
                    return 'Invalid credentials or too many failed attempts.';
                }

                if ($failed_attempts >= MAX_FAILED_ATTEMPTS_PWD_CHANGE) {
                    $lockUntil = date("Y-m-d H:i:s", time() + LOCK_ACCOUNT_DURATION);
                    if (!db_lock_user_pwd($user['id'], $lockUntil)) {
                        security_log('error', 'Could not update user lock status during failed password change.', [
                            'user_id' => $user['id'],
                            'email' => $user['email'],
                        ]);
                        return 'Invalid credentials or too many failed attempts.';
                    }
                    security_log('warning', 'User password change locked for too many attempts.', [
                        'user_id' => $user['id'],
                        'email' => $user['email'],
                    ]);
                    
                    $token = db_create_verification_token($user['id']);
                    if (!$token) {
                        security_log('error', 'Could not create or insert the verification token, possibly for an already existing one.', [
                            'user_id' => $user['id'],
                            'email' => $user['email'],
                        ]);
                        return 'Invalid credentials or too many failed attempts.';
                    }
                    if (!send_email($user['email'], 'PwdChangeLock', $token)) {
                        security_log('error', 'Error during send email for password change lock.', [
                            'user_id' => $user['id'],
                            'email' => $user['email'],
                        ]);
                    }
                }
                
                return 'Invalid credentials or too many failed attempts.';
            }

            try {
                $hashedPassword = hash_password_secure($newPassword);
            } catch (RuntimeException $exception) {
                security_log('error', 'Password hashing failed during password change.', [
                    'user_id' => $user['id'],
                    'email' => $user['email'],
                ]);
                return 'Something went wrong.';
            }
            $updates[] = 'password = ?';
            $types .= 's';
            $params[] = $hashedPassword;
        } catch (Exception $e) {
            security_log('error', 'Unhandled exception.', [
                'user_id' => $user['id'],
                'email' => $user['email'],
            ]);
            return 'Something went wrong.';
        }
    }

    if (!empty($updates)) {
        try {
            if (!db_update_profile($user['id'], $updates, $types, $params)) {
                security_log('error', 'Could not update user\'s profile', [
                    'user_id' => $user['id'],
                    'email' => $user['email'],
                ]);
                return 'Something went wrong.';
            }
            security_log('info', 'User profile updated correctly.', [
                'user_id' => $user['id'],
                'email' => $user['email'],
            ]);

            if (in_array("password = ?", $updates)) {
                $token = db_create_verification_token($user['id']);
                if (!$token) {
                    security_log('error', 'Could not create or insert the verification token, possibly for an already existing one.', [
                        'user_id' => $user['id'],
                        'email' => $user['email'],
                    ]);
                } elseif (!send_email($user['email'], 'PwdChange', $token)) {
                    security_log('error', 'Error during send email for password change notification.', [
                        'user_id' => $user['id'],
                        'email' => $user['email'],
                    ]);
                } else {
                    security_log('info', 'Password change notification email sent.', [
                        'user_id' => $user['id'],
                        'email' => $user['email'],
                    ]);
                }

                if(!db_delete_failed_pwd_change($user['id'])) {
                    security_log('info', 'No failed password changes found.', [
                        'user_id' => $user['id'],
                        'email' => $user['email'],
                    ]);
                } else {
                    security_log('info', 'User\'s failed password changes deleted.', [
                        'user_id' => $user['id'],
                        'email' => $user['email'],
                    ]);
                }
            }

            if (in_array("username = ?", $updates)) {
                $_SESSION['user']['username'] = $newUsername;
            }
        } catch (Exception $e) {
            security_log('error', 'Unhandled exception.', [
                'user_id' => $user['id'],
                'email' => $user['email'],
            ]);
            return 'An error occurred while updating profile.';
        }
        return 'Profile updated correctly.';
    }

    return 'You selected no changes.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Profile update blocked due to invalid CSRF token.', [
            'user_id' => $user['id'],
        ]);
        $error = 'Invalid request. Please try again.';
    } else {
        $rawUsername = $_POST['username'] ?? '';
        $rawOldPassword = $_POST['old_password'] ?? '';
        $rawPassword = $_POST['password'] ?? '';
        $rawConfirmPassword = $_POST['confirm_password'] ?? '';

        $result = update_profile($user, $rawUsername, $rawOldPassword, $rawPassword, $rawConfirmPassword);
        
        if ($result === 'Profile updated correctly.') {
            $success = $result;
            security_log('info', 'User changed his password.', ['user_id' => $user['id']]);
        } else {
            $error = $result;
            security_log('warning', 'Failed profile update.', ['user_id' => $user['id']]);
        }
    }
}

$pageTitle = 'My Profile';
include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>

<main class="layout narrow">
    <section class="panel">
        <div class="panel-head">
            <h2>My Profile</h2>
        </div>

        <?php if (!empty($user['is_admin'])): ?>
            <div class="profile-margin-bottom">
                <p><strong>Admin Account</strong></p>
            </div>
        <?php elseif (!empty($user['is_premium'])): ?>
            <div class="profile-margin-bottom">
                <p><strong>Premium Account</strong></p>
            </div>
        <?php endif; ?>
        
        <?php if ($error): ?>
            <div class="alert error profile-alert-error"><?php echo htmlspecialchars($error); ?></div>
        <?php endif; ?>
        <?php if ($success): ?>
            <div class="alert success profile-alert-success"><?php echo htmlspecialchars($success); ?></div>
        <?php endif; ?>

        <form action="profile.php" method="POST">
            <input type="hidden" name="anti_csrf_token" value="<?php echo htmlspecialchars($_SESSION['anti_csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">

            <div class="profile-margin-bottom">
                <label for="email" class="profile-label">Email (Read-only)</label>
                <input type="email" id="email" value="<?php echo htmlspecialchars($user['email']); ?>" disabled class="profile-input">
            </div>

            <div class="profile-margin-bottom">
                <label for="username" class="profile-label">Username</label>
                <input type="text" name="username" id="username" value="<?php echo htmlspecialchars($user['username']); ?>" required class="profile-input">
            </div>

            <div class="profile-margin-bottom-1-5">
                <button type="button" id="toggle-password-btn" class="button outline profile-btn-outline">
                        <img src="assets/images/lock.svg" alt="Change password" width="16" height="16" id="lock-icon">
                        <img src="assets/images/cancel.svg" alt="Cancel" width="16" height="16" id="cancel-icon" class="profile-cancel-hidden">
                    <span id="toggle-label">Change Password</span>
                </button>

                <div id="password-fields" class="profile-password-fields">
                    <div class="profile-margin-bottom">
                        <label for="old_password" class="profile-label">Current Password</label>
                        <input type="password" name="old_password" id="old_password" autocomplete="current-password" class="profile-input">
                    </div>

                    <div class="profile-margin-bottom">
                        <label for="password" class="profile-label">New Password</label>
                        <input type="password" name="password" id="password" autocomplete="new-password" class="profile-input">
                    </div>

                    <div class="profile-margin-bottom-0">
                        <label for="confirm_password" class="profile-label">Confirm New Password</label>
                        <input type="password" name="confirm_password" id="confirm_password" autocomplete="new-password" class="profile-input">
                    </div>
                </div>
            </div>

            <div class="form-actions profile-form-actions">
                <button type="submit" class="button profile-btn-submit">
                    Update Profile
                </button>
            </div>
        </form>
    </section>
</main>

<script src="assets/js/profile.js"></script>

<?php include __DIR__ . '/../partials/footer.php'; ?>
