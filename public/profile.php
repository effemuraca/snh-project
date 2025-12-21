<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();

define('MAX_FAILED_ATTEMPTS_PWD_CHANGE', 3);
define('FAILED_ATTEMPTS_WINDOW', 10);
define('LOCK_ACCOUNT_DURATION', 30*60);

$user = current_user();
$error = '';
$success = '';

function update_profile(array $user, ?string $rawUsername, ?string $rawOldPassword, ?string $rawPassword, ?string $rawConfirmPassword): array {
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

        try {
            // FORSE METTERE BY ID???
            $user = db_get_verified_user_by_email($user['email']);
            if (!$user) {
                // Don't reveal that the user doesn't exist
                return 'Something went wrong.';
            }

            if (!empty($user['locked_pwd_until']) && strtotime($user['locked_pwd_until']) > time()) {
                return 'Invalid credentials or too many failed attempts.';
            }

            // Check old password
            if (empty($user['password']) || !verify_password_secure($oldPassword, $user['password'])) {
                // Check failed attempts
                $failed_attempts = db_count_failed_pwd_change($user['id'], FAILED_ATTEMPTS_WINDOW);

                if ($failed_attempts + 1 >= MAX_FAILED_ATTEMPTS_PWD_CHANGE) {
                    $lockUntil = date("Y-m-d H:i:s", time() + LOCK_ACCOUNT_DURATION);
                    if (!db_lock_user_pwd($user['id'], $lockUntil)) {
                        security_log('error', 'Could not update user lock status during failed login.', [
                            'user_id' => $user['id'],
                        ]);
                    }
                }
                db_record_failed_login($user['id']);
                return 'Invalid credentials or too many failed attempts.';
            }
            
            $hashedPassword = hash_password_secure($newPassword);
            $updates[] = 'password = ?';
            $types .= 's';
            $params[] = $hashedPassword;
        } catch (RuntimeException $e) {
            security_log('error', 'Password hashing failed.', ['user_id' => $user['id']]);
            return 'Error processing password.';
        }
    }

    if (!empty($updates)) {
        try {
            db_update_profile($user['id'], $updates, $types, $params);
            security_log('info', 'User updated profile.', ['user_id' => $user['id']]);
            return ['success' => true, 'message' => 'Profile updated successfully.'];
        } catch (mysqli_sql_exception $e) {
            // db_update_profile logs the error
            return ['success' => false, 'message' => 'An error occurred while updating profile.'];
        }
    }

    return 'Profile updated correctly.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $rawUsername = filter_input(INPUT_POST, 'username', FILTER_UNSAFE_RAW) ?? '';
    $rawOldPassword = filter_input(INPUT_POST, 'old_password') ?? '';
    $rawPassword = filter_input(INPUT_POST, 'password') ?? '';
    $rawConfirmPassword = filter_input(INPUT_POST, 'confirm_password') ?? '';

    $result = update_profile($user, $rawUsername, $rawOldPassword, $rawPassword, $rawConfirmPassword);
    
    if ($result['success']) {
        if (!empty($result['message'])) {
            $success = $result['message'];
            db_refresh_session_user($user['id']);
            $user = current_user(); // Refresh local variable
        }
    } else {
        $error = $result['message'];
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

<script>
document.addEventListener('DOMContentLoaded', function() {
    const toggleBtn = document.getElementById('toggle-password-btn');
    const passwordFields = document.getElementById('password-fields');
    
    if (toggleBtn && passwordFields) {
        toggleBtn.addEventListener('click', function() {
            const isHidden = passwordFields.style.display === 'none';
            passwordFields.style.display = isHidden ? 'block' : 'none';
            
            // Update button state
            if (isHidden) {
                toggleBtn.style.background = 'var(--accent)';
                toggleBtn.style.color = '#000';
                toggleBtn.innerHTML = `
                    <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
                    Cancel Password Change
                `;
            } else {
                toggleBtn.style.background = 'transparent';
                toggleBtn.style.color = 'var(--accent)';
                toggleBtn.innerHTML = `
                    <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                    Change Password
                `;
                
                // Clear fields when hiding
                document.getElementById('old_password').value = '';
                document.getElementById('password').value = '';
                document.getElementById('confirm_password').value = '';
            }
        });
    }
});
</script>

<?php include __DIR__ . '/../partials/footer.php'; ?>
