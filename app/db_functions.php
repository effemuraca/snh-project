<?php
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

$conn = null;
try {
    $conn = mysqli_connect(DB_HOST, DB_USER, DB_PASS, DB_NAME);
    mysqli_set_charset($conn, 'utf8mb4');
} catch (mysqli_sql_exception $e) {
    security_log('error', 'Database connection error during bootstrap.', [
        'error' => $e->getMessage(),
    ]);
    // FIX: Use redirect instead of die to avoid leaking sensitive info
    redirect_to('error.php');
}

function execute_query(string $query, string $types = '', array $params = []) : int
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, $query);
        if ($types && $params) {
            mysqli_stmt_bind_param($stmt, $types, ...$params);
        }
        mysqli_stmt_execute($stmt);
        return mysqli_stmt_affected_rows($stmt);
    } catch (mysqli_sql_exception $e) {
        security_log('warning', 'Database error executing query.', [
            'query' => $query,
            'params' => $params,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function execute_insert_query(string $query, string $types = '', array $params = []) : int
{
    global $conn;
    execute_query($query, $types, $params);
    return mysqli_insert_id($conn);
}

function fetch_all_query(string $query, string $types = '', array $params = []) : array
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, $query);
        if ($types && $params) {
            mysqli_stmt_bind_param($stmt, $types, ...$params);
        }
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if (!$result) {
            return [];
        }
        $rows = [];
        while ($row = mysqli_fetch_assoc($result)) {
            $rows[] = $row;
        }
        return $rows;
    } catch (mysqli_sql_exception $e) {
        security_log('warning', 'Database error fetching query results.', [
            'query' => $query,
            'params' => $params,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function fetch_one_query(string $query, string $types = '', array $params = []) : array
{
    $rows = fetch_all_query($query, $types, $params);
    return $rows[0] ?? [];
}

function fetch_value_query(string $query, string $types = '', array $params = [])
{
    $row = fetch_one_query($query, $types, $params);
    if (empty($row)) {
        return null;
    }
    return array_values($row)[0];
}

function db_create_user_token(int $user_id, string $purpose) : ?string
{
    for ($i = 0; $i < 3; $i++) {
        $token = bin2hex(random_bytes(TOKEN_BYTE_LENGTH));
        $token_hash = hash('sha256', $token);
        $expires_at = date('Y-m-d H:i:s', time() + TOKEN_EXPIRATION_MINUTES * 60);
        try {
            execute_query('INSERT INTO user_tokens (user_id, purpose, token_hash, expires_at) VALUES (?, ?, ?, ?)', 'isss', [$user_id, $purpose, $token_hash, $expires_at]);
            return $token;
        } catch (mysqli_sql_exception $e) {
            if ($e->getCode() !== 1062) {
                // Not a duplicate key error
                security_log('error', 'Database error creating user token.', [
                    'user_id' => $user_id,
                    'purpose' => $purpose,
                    'exception' => $e->getMessage()
                ]);
                throw $e;
            }
            // Duplicate key error
            $errorMsg = $e->getMessage();
            if (strpos($errorMsg, 'uniq_user_purpose') !== false) {
                // Duplicate (user_id, purpose), update existing row
                try {
                    execute_query('UPDATE user_tokens SET token_hash = ?, expires_at = ? WHERE user_id = ? AND purpose = ?', 'ssis', [$token_hash, $expires_at, $user_id, $purpose]);
                    return $token;
                } catch (mysqli_sql_exception $e) {
                    security_log('error', 'Database error updating user token.', [
                        'user_id' => $user_id,
                        'purpose' => $purpose,
                        'exception' => $e->getMessage()
                    ]);
                    throw $e;
                }
            }
            // Duplicate token_hash, continue loop
            continue;
        }
    }
    // Exhausted retries
    return null;
}

function db_delete_user_token(string $token, string $purpose) : bool
{
    $token_hash = hash('sha256', $token);
    try {
        return execute_query('DELETE FROM user_tokens WHERE purpose = ? AND token_hash = ?', 'ss', [$purpose, $token_hash]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error deleting user token.', [
            'purpose' => $purpose,
            'token_hash_prefix' => substr($token_hash, 0, 8) . '...',
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_get_user_by_email(string $email) : array
{
    try {
        return fetch_one_query('SELECT * FROM users WHERE email = ? LIMIT 1', 's', [$email]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching user by email.', [
            'email' => $email,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_toggle_user_premium(int $userId) : bool
{
    try {
        return execute_query('UPDATE users SET is_premium = 1 - is_premium WHERE id = ?', 'i', [$userId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error toggling user premium status.', [
            'user_id' => $userId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_toggle_user_admin(int $userId) : bool
{
    try {
        return execute_query('UPDATE users SET is_admin = 1 - is_admin WHERE id = ?', 'i', [$userId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error toggling user admin status.', [
            'user_id' => $userId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_get_all_users() : array
{
    try {
        return fetch_all_query('SELECT * FROM users ORDER BY created_at DESC');
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching all users.', [
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_get_lyrics(int $userId, bool $isPremium, bool $isAdmin) : array
{
    try {
        if ($isPremium || $isAdmin) {
            return fetch_all_query('SELECT lyrics.*, users.username AS author FROM lyrics JOIN users ON lyrics.user_id = users.id ORDER BY lyrics.created_at DESC');
        }
        return fetch_all_query('SELECT lyrics.*, users.username AS author FROM lyrics JOIN users ON lyrics.user_id = users.id WHERE (lyrics.is_premium = 0 OR lyrics.user_id = ?) ORDER BY lyrics.created_at DESC', 'i', [$userId]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching lyrics for user.', [
            'user_id' => $userId,
            'is_premium' => $isPremium,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_get_audios(int $userId, bool $isPremium, bool $isAdmin) : array
{
    try {
        if ($isPremium || $isAdmin) {
            return fetch_all_query('SELECT audios.*, users.username AS author FROM audios JOIN users ON audios.user_id = users.id ORDER BY audios.created_at DESC');
        }
        return fetch_all_query('SELECT audios.*, users.username AS author FROM audios JOIN users ON audios.user_id = users.id WHERE (audios.is_premium = 0 OR audios.user_id = ?) ORDER BY audios.created_at DESC', 'i', [$userId]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching audios for user.', [
            'user_id' => $userId,
            'is_premium' => $isPremium,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_get_user_lyrics(int $userId) : array
{
    try {
        return fetch_all_query('SELECT * FROM lyrics WHERE user_id = ? ORDER BY created_at DESC', 'i', [$userId]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching user lyrics.', [
            'user_id' => $userId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_get_user_audios(int $userId) : array
{
    try {
        return fetch_all_query('SELECT * FROM audios WHERE user_id = ? ORDER BY created_at DESC', 'i', [$userId]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching user audios.', [
            'user_id' => $userId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_get_audio_with_author(int $audioId) : array
{
    try {
        return fetch_one_query('SELECT audios.*, users.username AS author FROM audios JOIN users ON audios.user_id = users.id WHERE audios.id = ? LIMIT 1', 'i', [$audioId]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching audio with author.', [
            'audio_id' => $audioId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_get_verified_user_by_email(string $email) : array
{
    try {
        return fetch_one_query('SELECT * FROM users WHERE email = ? AND is_verified = 1 LIMIT 1', 's', [$email]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching verified user by email.', [
            'email' => $email,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_count_failed_logins(int $userId, int $window) : int
{
    try {
        return (int) fetch_value_query('SELECT COUNT(*) AS failed_attempts FROM failed_login WHERE user_id = ? AND occurred_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)', 'ii', [$userId, $window]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error counting failed login attempts.', [
            'user_id' => $userId,
            'window' => $window,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_count_failed_pwd_change(int $userId, int $window) : int
{
    try {
        return (int) fetch_value_query('SELECT COUNT(*) AS failed_attempts FROM failed_password_change WHERE user_id = ? AND occurred_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)', 'ii', [$userId, $window]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error counting failed password change attempts.', [
            'user_id' => $userId,
            'window' => $window,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_lock_user(int $userId, string $lockUntil) : bool
{
    try {
        return execute_query('UPDATE users SET locked_until = ? WHERE id = ?', 'si', [$lockUntil, $userId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error locking user account.', [
            'user_id' => $userId,
            'lock_until' => $lockUntil,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_lock_user_pwd(int $userId, string $lockUntil) : bool
{
    try {
        return execute_query('UPDATE users SET locked_pwd_until = ? WHERE id = ?', 'si', [$lockUntil, $userId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error locking user password change.', [
            'user_id' => $userId,
            'lock_until' => $lockUntil,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_delete_failed_pwd_change(int $userId) : bool
{
    try {
        return execute_query('DELETE FROM failed_password_change WHERE user_id = ?', 'i', [$userId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error deleting user failed password changes.', [
            'user_id' => $userId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_delete_failed_login(int $userId) : bool
{
    try {
        return execute_query('DELETE FROM failed_login WHERE user_id = ?', 'i', [$userId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error deleting user failed logins.', [
            'user_id' => $userId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_record_failed_login(int $userId) : bool
{
    try {
        return execute_query('INSERT INTO failed_login (user_id) VALUES (?)', 'i', [$userId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error recording failed login attempt.', [
            'user_id' => $userId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_record_failed_pwd_change(int $userId) : bool
{
    try {
        return execute_query('INSERT INTO failed_password_change (user_id) VALUES (?)', 'i', [$userId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error recording failed password change attempt.', [
            'user_id' => $userId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_check_email_exists(string $email) : bool
{
    try {
        return !empty(fetch_one_query('SELECT id FROM users WHERE email = ? LIMIT 1', 's', [$email]));
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during email existence check.', [
            'email_attempt' => $email,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_check_username_exists(string $username) : bool
{
    try {
        return !empty(fetch_one_query('SELECT id FROM users WHERE username = ? LIMIT 1', 's', [$username]));
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during username existence check.', [
            'username_attempt' => $username,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_register_user(string $username, string $email, string $hashedPassword) : int
{
    try {
        return execute_insert_query('INSERT INTO users (username, email, password, is_premium, is_admin, is_verified) VALUES (?, ?, ?, 0, 0, 0)', 'sss', [$username, $email, $hashedPassword]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during user registration.', [
            'username_attempt' => $username,
            'email_attempt' => $email,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_update_user_password(int $userId, string $hashedPassword) : bool
{
    try {
        return execute_query('UPDATE users SET password = ? WHERE id = ?', 'si', [$hashedPassword, $userId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error updating user password.', [
            'user_id' => $userId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_update_user_username(int $userId, string $newUsername) : bool
{
    try {
        return execute_query('UPDATE users SET username = ? WHERE id = ?', 'si', [$newUsername, $userId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error updating username.', [
            'user_id' => $userId,
            'new_username' => $newUsername,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_insert_audio(int $userId, string $title, int $isPremium) : int
{
    try {
        return execute_insert_query('INSERT INTO audios (user_id, title, is_premium, created_at) VALUES (?, ?, ?, NOW())', 'isi', [$userId, $title, $isPremium]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during audio upload.', [
            'user_id' => $userId,
            'title' => $title,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_delete_audio(int $audioId) : bool
{
    try {
        return execute_query('DELETE FROM audios WHERE id = ?', 'i', [$audioId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error deleting audio record.', [
            'audio_id' => $audioId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_insert_lyric(int $userId, string $title, string $content, int $isPremium) : bool
{
    try {
        return execute_query('INSERT INTO lyrics (user_id, title, content, is_premium, created_at) VALUES (?, ?, ?, ?, NOW())', 'issi', [$userId, $title, $content, $isPremium]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during lyric submission.', [
            'user_id' => $userId,
            'title' => $title,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_get_user_id_from_user_token(string $token, string $purpose) : int
{
    $token_hash = hash('sha256', $token);
    try {
        $row = fetch_one_query('SELECT user_id FROM user_tokens WHERE purpose = ? AND token_hash = ? AND expires_at > NOW() LIMIT 1', 'ss', [$purpose, $token_hash]);
        return empty($row) ? -1 : (int) $row['user_id'];
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching user ID from user token.', [
            'purpose' => $purpose,
            'token_hash_prefix' => substr($token_hash, 0, 8) . '...',
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_verify_user(int $userId) : bool
{
    try {
        return execute_query('UPDATE users SET is_verified = 1 WHERE id = ?', 'i', [$userId]) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error verifying user.', [
            'user_id' => $userId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_get_lyric_with_author(int $lyricId) : array
{
    try {
        return fetch_one_query('SELECT lyrics.*, users.username AS author FROM lyrics JOIN users ON lyrics.user_id = users.id WHERE lyrics.id = ? LIMIT 1', 'i', [$lyricId]);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching lyric with author.', [
            'lyric_id' => $lyricId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}

function db_check_username_exists_exclude_user(string $username, int $excludeUserId) : bool
{
    try {
        return !empty(fetch_one_query('SELECT id FROM users WHERE username = ? AND id != ?', 'si', [$username, $excludeUserId]));
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during username existence check excluding user.', [
            'username_attempt' => $username,
            'exclude_user_id' => $excludeUserId,
            'exception' => $e->getMessage()
        ]);
        throw $e;
    }
}
