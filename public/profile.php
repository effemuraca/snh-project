<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
require_activity();
update_last_activity();

$user = current_user();
$error = '';
$success = '';

function update_profile(array $user, ?string $rawUsername, ?string $rawOldPassword, ?string $rawPassword, ?string $rawConfirmPassword): string {
    $newUsername = trim($rawUsername);
    $oldPassword = trim($rawOldPassword);
    $newPassword = trim($rawPassword);
    $confirmPassword = trim($rawConfirmPassword);

    $updates = [];
    $types = '';
    $params = [];

    // Validate Username
    if ($newUsername && $newUsername !== $user['username']) {
        if (!preg_match('/^[A-Za-z0-9_\-]{3,50}$/', $newUsername)) {
            return 'Username must be between 3 and 50 characters and contain only letters, numbers, underscores, and hyphens.';
        }
        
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
                return 'Invalid credentials or too many failed attempts.';
            }

            // Check old password
            if (empty($user['password']) || !verify_password_secure($oldPassword, $user['password'])) {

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
        $rawUsername = filter_input(INPUT_POST, 'username', FILTER_UNSAFE_RAW) ?? '';
        $rawOldPassword = filter_input(INPUT_POST, 'old_password') ?? '';
        $rawPassword = filter_input(INPUT_POST, 'password') ?? '';
        $rawConfirmPassword = filter_input(INPUT_POST, 'confirm_password') ?? '';

        $result = update_profile($user, $rawUsername, $rawOldPassword, $rawPassword, $rawConfirmPassword);
        
        if ($result === 'Profile updated correctly.') {
            $success = $result;
            security_log('info', 'User changed his password.', ['user_id' => $user['id']]);
        } else {
            $error = $result;
            security_log('warning', 'Failed password change attempt.', ['user_id' => $user['id']]);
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
        
        <?php if ($error): ?>
            <div class="alert error" style="color: var(--danger); margin-bottom: 1rem;"><?php echo htmlspecialchars($error); ?></div>
        <?php endif; ?>
        <?php if ($success): ?>
            <div class="alert success" style="color: var(--accent); margin-bottom: 1rem;"><?php echo htmlspecialchars($success); ?></div>
        <?php endif; ?>

        <form action="profile.php" method="POST">
            <input type="hidden" name="anti_csrf_token" value="<?php echo htmlspecialchars($_SESSION['anti_csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">

            <div style="margin-bottom: 1rem;">
                <label for="email" style="display: block; margin-bottom: 0.5rem; color: var(--muted);">Email (Read-only)</label>
                <input type="email" id="email" value="<?php echo htmlspecialchars($user['email']); ?>" disabled 
                       style="width: 100%; padding: 12px; background: var(--bg); border: 1px solid var(--border); color: var(--muted); border-radius: 8px;">
            </div>

            <div style="margin-bottom: 1rem;">
                <label for="username" style="display: block; margin-bottom: 0.5rem; color: var(--muted);">Username</label>
                <input type="text" name="username" id="username" value="<?php echo htmlspecialchars($user['username']); ?>" required
                       style="width: 100%; padding: 12px; background: var(--bg); border: 1px solid var(--border); color: var(--text); border-radius: 8px;">
            </div>

            <div style="margin-bottom: 1.5rem;">
                <button type="button" id="toggle-password-btn" class="button outline" 
                        style="background: transparent; border: 1px solid var(--accent); color: var(--accent); padding: 10px 20px; border-radius: 8px; font-weight: 600; cursor: pointer; display: flex; align-items: center; gap: 8px; transition: all 0.2s ease; margin: 0 auto;">
                    <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                    Change Password
                </button>

                <div id="password-fields" style="display: none; margin-top: 1.5rem; padding: 1.5rem; border: 1px solid var(--border); border-radius: 12px; background: var(--card-alt); animation: slideDown 0.3s ease-out;">
                    <div style="margin-bottom: 1rem;">
                        <label for="old_password" style="display: block; margin-bottom: 0.5rem; color: var(--muted);">Current Password</label>
                        <input type="password" name="old_password" id="old_password" autocomplete="current-password"
                               style="width: 100%; padding: 12px; background: var(--bg); border: 1px solid var(--border); color: var(--text); border-radius: 8px;">
                    </div>

                    <div style="margin-bottom: 1rem;">
                        <label for="password" style="display: block; margin-bottom: 0.5rem; color: var(--muted);">New Password</label>
                        <input type="password" name="password" id="password" autocomplete="new-password"
                               style="width: 100%; padding: 12px; background: var(--bg); border: 1px solid var(--border); color: var(--text); border-radius: 8px;">
                    </div>

                    <div style="margin-bottom: 0;">
                        <label for="confirm_password" style="display: block; margin-bottom: 0.5rem; color: var(--muted);">Confirm New Password</label>
                        <input type="password" name="confirm_password" id="confirm_password" autocomplete="new-password"
                               style="width: 100%; padding: 12px; background: var(--bg); border: 1px solid var(--border); color: var(--text); border-radius: 8px;">
                    </div>
                </div>
            </div>

            <div class="form-actions" style="text-align: center;">
                <button type="submit" class="button" 
                        style="background: var(--accent); color: #000; border: none; padding: 12px 24px; border-radius: 8px; font-weight: 600; cursor: pointer;">
                    Update Profile
                </button>
            </div>
        </form>
    </section>
</main>

<script src="assets/js/profile.js"></script>

<?php include __DIR__ . '/../partials/footer.php'; ?>
