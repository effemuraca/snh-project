<?php

function db_create_user_token(int $user_id, string $purpose) : ?string
{
    global $conn;
    for ($i = 0; $i < 3; $i++) {
        $token = bin2hex(random_bytes(TOKEN_BYTE_LENGTH));
        $token_hash = hash('sha256', $token);
        $expires_at = date('Y-m-d H:i:s', time() + TOKEN_EXPIRATION_MINUTES * 60);
        $stmt = null;
        try {
            $stmt = mysqli_prepare($conn, 'INSERT INTO user_tokens (user_id, purpose, token_hash, expires_at) VALUES (?, ?, ?, ?)');
            mysqli_stmt_bind_param($stmt, 'isss', $user_id, $purpose, $token_hash, $expires_at);
            mysqli_stmt_execute($stmt);
            if (mysqli_stmt_affected_rows($stmt) > 0) {
                return $token;
            }
        } catch (mysqli_sql_exception $e) {
            if ($e->getCode() === 1062) {
                // Duplicate key error - check which key failed
                $errorMsg = $e->getMessage();
                if (strpos($errorMsg, 'uniq_user_purpose') !== false) {
                    // Duplicate (user_id, purpose) - update existing row with new token
                    mysqli_stmt_close($stmt);
                    $stmt = null;
                    try {
                        $stmt = mysqli_prepare($conn, 'UPDATE user_tokens SET token_hash = ?, expires_at = ? WHERE user_id = ? AND purpose = ?');
                        mysqli_stmt_bind_param($stmt, 'ssis', $token_hash, $expires_at, $user_id, $purpose);
                        mysqli_stmt_execute($stmt);
                        if (mysqli_stmt_affected_rows($stmt) > 0) {
                            return $token;
                        }
                    } catch (mysqli_sql_exception $updateEx) {
                        security_log('error', 'Database error updating user token.', [
                            'user_id' => $user_id,
                            'purpose' => $purpose,
                        ]);
                        throw new Exception('Database error');
                    }
                }
                // If duplicate is on token_hash, continue loop to retry with new token
                continue;
            }
            // Other database error
            security_log('error', 'Database error creating user token.', [
                'user_id' => $user_id,
                'purpose' => $purpose,
            ]);
            throw new Exception('Database error');
        } finally {
            if ($stmt) {
                mysqli_stmt_close($stmt);
            }
        }
    }
    // Exhausted retries
    return null;
}

function db_delete_user_token(string $token, string $purpose) : bool
{
    global $conn;
    $token_hash = hash('sha256', $token);
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'DELETE FROM user_tokens WHERE purpose = ? AND token_hash = ?');
        mysqli_stmt_bind_param($stmt, 'ss', $purpose, $token_hash);
        mysqli_stmt_execute($stmt);
        return (mysqli_stmt_affected_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error deleting user token.', [
            'purpose' => $purpose,
            'token_hash_prefix' => substr($token_hash, 0, 8) . '...',
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_get_user_by_email(string $email) : array
{
    global $conn;
    $stmt = null;
    $user = [];
    try {
        $stmt = mysqli_prepare($conn, 'SELECT * FROM users WHERE email = ? LIMIT 1');
        mysqli_stmt_bind_param($stmt, 's', $email);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($result && mysqli_num_rows($result) > 0) {
            $user = mysqli_fetch_assoc($result);
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching user by email.', [
            'email' => $email,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $user;
}

function db_toggle_user_premium(int $userId) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'UPDATE users SET is_premium = 1 - is_premium WHERE id = ?');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        return (mysqli_stmt_affected_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error toggling user premium status.', [
            'user_id' => $userId,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_toggle_user_admin(int $userId) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'UPDATE users SET is_admin = 1 - is_admin WHERE id = ?');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        return (mysqli_stmt_affected_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error toggling user admin status.', [
            'user_id' => $userId,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_get_all_users() : array
{
    global $conn;
    $users = [];
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT * FROM users ORDER BY created_at DESC');
        mysqli_stmt_execute($stmt);
        $usersResult = mysqli_stmt_get_result($stmt);
        while ($row = mysqli_fetch_assoc($usersResult)) {
            $users[] = $row;
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching all users.');
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $users;
}

function db_get_lyrics(int $userId, bool $isPremium, bool $isAdmin) : array
{
    global $conn;
    $lyrics = [];
    $stmt = null;
    try {
        if ($isPremium || $isAdmin) {
            $stmt = mysqli_prepare($conn, 'SELECT lyrics.*, users.username AS author FROM lyrics JOIN users ON lyrics.user_id = users.id ORDER BY lyrics.created_at DESC');
            mysqli_stmt_execute($stmt);
        } else {
            $stmt = mysqli_prepare($conn, 'SELECT lyrics.*, users.username AS author FROM lyrics JOIN users ON lyrics.user_id = users.id WHERE (lyrics.is_premium = 0 OR lyrics.user_id = ?) ORDER BY lyrics.created_at DESC');
            mysqli_stmt_bind_param($stmt, 'i', $userId);
            mysqli_stmt_execute($stmt);
        }
        $lyricsResult = mysqli_stmt_get_result($stmt);
        while ($row = mysqli_fetch_assoc($lyricsResult)) {
            $lyrics[] = $row;
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching lyrics for user.', [
            'user_id' => $userId,
            'is_premium' => $isPremium
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $lyrics;
}

function db_get_audios(int $userId, bool $isPremium, bool $isAdmin) : array
{
    global $conn;
    $audios = [];
    $stmt = null;
    try {
        if ($isPremium || $isAdmin) {
            $stmt = mysqli_prepare($conn, 'SELECT audios.*, users.username AS author FROM audios JOIN users ON audios.user_id = users.id ORDER BY audios.created_at DESC');
            mysqli_stmt_execute($stmt);
        } else {
            $stmt = mysqli_prepare($conn, 'SELECT audios.*, users.username AS author FROM audios JOIN users ON audios.user_id = users.id WHERE (audios.is_premium = 0 OR audios.user_id = ?) ORDER BY audios.created_at DESC');
            mysqli_stmt_bind_param($stmt, 'i', $userId);
            mysqli_stmt_execute($stmt);
        }
        $audiosResult = mysqli_stmt_get_result($stmt);
        while ($row = mysqli_fetch_assoc($audiosResult)) {
            $audios[] = $row;
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching audios for user.', [
            'user_id' => $userId,
            'is_premium' => $isPremium
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $audios;
}

function db_get_user_lyrics(int $userId) : array
{
    global $conn;
    $userLyrics = [];
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT * FROM lyrics WHERE user_id = ? ORDER BY created_at DESC');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        $lyricsResult = mysqli_stmt_get_result($stmt);
        while ($row = mysqli_fetch_assoc($lyricsResult)) {
            $userLyrics[] = $row;
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching user lyrics.', [
            'user_id' => $userId
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $userLyrics;
}

function db_get_user_audios(int $userId) : array
{
    global $conn;
    $userAudios = [];
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT * FROM audios WHERE user_id = ? ORDER BY created_at DESC');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        $audioResult = mysqli_stmt_get_result($stmt);
        while ($row = mysqli_fetch_assoc($audioResult)) {
            $userAudios[] = $row;
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching user audios.', [
            'user_id' => $userId
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $userAudios;
}

function db_get_audio_with_author(int $audioId) : array
{
    global $conn;
    $stmt = null;
    $audio = [];
    try {
        $stmt = mysqli_prepare($conn, 'SELECT audios.*, users.username AS author FROM audios JOIN users ON audios.user_id = users.id WHERE audios.id = ? LIMIT 1');
        mysqli_stmt_bind_param($stmt, 'i', $audioId);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($result && mysqli_num_rows($result) === 1) {
            $audio = mysqli_fetch_assoc($result);
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching audio with author.', [
            'audio_id' => $audioId
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $audio;
}

function db_get_verified_user_by_email(string $email) : array
{
    global $conn;
    $stmt = null;
    $user = [];
    try {
        $stmt = mysqli_prepare($conn, 'SELECT * FROM users WHERE email = ? AND is_verified = 1 LIMIT 1');
        mysqli_stmt_bind_param($stmt, 's', $email);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($result && mysqli_num_rows($result) === 1) {
            $user = mysqli_fetch_assoc($result);
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching verified user by email.', [
            'email' => $email,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $user;
}

function db_count_failed_logins(int $userId, int $window) : int
{
    global $conn;
    $failed_attempts = -1;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, "SELECT COUNT(*) AS failed_attempts FROM failed_login WHERE user_id = ? AND occurred_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)");
        mysqli_stmt_bind_param($stmt, 'ii', $userId, $window);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_bind_result($stmt, $failed_attempts);
        mysqli_stmt_fetch($stmt);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error counting failed login attempts.', [
            'user_id' => $userId,
            'window' => $window,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $failed_attempts;
}

function db_count_failed_pwd_change(int $userId, int $window) : int
{
    global $conn;
    $failed_attempts = -1;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, "SELECT COUNT(*) AS failed_attempts FROM failed_password_change WHERE user_id = ? AND occurred_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)");
        mysqli_stmt_bind_param($stmt, 'ii', $userId, $window);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_bind_result($stmt, $failed_attempts);
        mysqli_stmt_fetch($stmt);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error counting failed password change attempts.', [
            'user_id' => $userId,
            'window' => $window,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $failed_attempts;
}

function db_lock_user(int $userId, string $lockUntil) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, "UPDATE users SET locked_until = ? WHERE id = ?");
        mysqli_stmt_bind_param($stmt, 'si', $lockUntil, $userId);
        mysqli_stmt_execute($stmt);
        return (mysqli_stmt_affected_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error locking user account.', [
            'user_id' => $userId,
            'lock_until' => $lockUntil,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_lock_user_pwd(int $userId, string $lockUntil) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, "UPDATE users SET locked_pwd_until = ? WHERE id = ?");
        mysqli_stmt_bind_param($stmt, 'si', $lockUntil, $userId);
        mysqli_stmt_execute($stmt);
        return mysqli_stmt_affected_rows($stmt) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error locking user password change.', [
            'user_id' => $userId,
            'lock_until' => $lockUntil,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_delete_failed_pwd_change(int $userId) : bool
{
    global $conn;
    $stmt = null;

    try {
        $stmt = mysqli_prepare($conn, "DELETE FROM failed_password_change WHERE user_id = ?");
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        return mysqli_stmt_affected_rows($stmt) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error deleting user failed password changes.', [
            'user_id' => $userId,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_delete_failed_login(int $userId) : bool
{
    global $conn;
    $stmt = null;

    try {
        $stmt = mysqli_prepare($conn, "DELETE FROM failed_login WHERE user_id = ?");
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        return mysqli_stmt_affected_rows($stmt) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error deleting user failed logins.', [
            'user_id' => $userId,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_record_failed_login(int $userId) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'INSERT INTO failed_login (user_id) VALUES (?)');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        return (mysqli_stmt_affected_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error recording failed login attempt.', [
            'user_id' => $userId,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_record_failed_pwd_change(int $userId) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'INSERT INTO failed_password_change (user_id) VALUES (?)');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        return (mysqli_stmt_affected_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error recording failed password change attempt.', [
            'user_id' => $userId,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_check_email_exists(string $email) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT id FROM users WHERE email = ? LIMIT 1');
        mysqli_stmt_bind_param($stmt, 's', $email);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_store_result($stmt);
        return (mysqli_stmt_num_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during email existence check.', [
            'email_attempt' => $email,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_check_username_exists(string $username) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT id FROM users WHERE username = ? LIMIT 1');
        mysqli_stmt_bind_param($stmt, 's', $username);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_store_result($stmt);
        return (mysqli_stmt_num_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during username existence check.', [
            'username_attempt' => $username,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_register_user(string $username, string $email, string $hashedPassword) : int
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'INSERT INTO users (username, email, password, is_premium, is_admin, is_verified) VALUES (?, ?, ?, 0, 0, 0)');
        mysqli_stmt_bind_param($stmt, 'sss', $username, $email, $hashedPassword);
        mysqli_stmt_execute($stmt);
        return mysqli_insert_id($conn);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during user registration.', [
            'username_attempt' => $username,
            'email_attempt' => $email,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return -1;
}

function db_update_user_password(int $userId, string $hashedPassword) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'UPDATE users SET password = ? WHERE id = ?');
        mysqli_stmt_bind_param($stmt, 'si', $hashedPassword, $userId);
        mysqli_stmt_execute($stmt);
        return (mysqli_stmt_affected_rows($stmt) > 0);
    } catch (Exception $e) {
        security_log('error', 'Database error updating user password.', [
            'user_id' => $userId,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_insert_audio(int $userId, string $title, int $isPremium) : int
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'INSERT INTO audios (user_id, title, is_premium, created_at) VALUES (?, ?, ?, NOW())');
        mysqli_stmt_bind_param($stmt, 'isi', $userId, $title, $isPremium);
        mysqli_stmt_execute($stmt);
        return mysqli_insert_id($conn);
    } catch (mysqli_sql_exception $e) {
        if ($e->getCode() === 1062) {
            // Duplicate title+author
            throw new Exception('duplicate');
        }
        security_log('error', 'Database error during audio upload.', [
            'user_id' => $userId
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_delete_audio(int $audioId) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'DELETE FROM audios WHERE id = ?');
        mysqli_stmt_bind_param($stmt, 'i', $audioId);
        mysqli_stmt_execute($stmt);
        return (mysqli_stmt_affected_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error deleting audio record.', [
            'audio_id' => $audioId,
            'error' => $e->getMessage()
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_insert_lyric(int $userId, string $title, string $content, int $isPremium) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'INSERT INTO lyrics (user_id, title, content, is_premium, created_at) VALUES (?, ?, ?, ?, NOW())');
        mysqli_stmt_bind_param($stmt, 'issi', $userId, $title, $content, $isPremium);
        mysqli_stmt_execute($stmt);
        return (mysqli_stmt_affected_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        if ($e->getCode() === 1062) {
            // Duplicate title+author
            throw new Exception('duplicate');
        }
        security_log('error', 'Database error during lyric submission.', [
            'user_id' => $userId
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_get_user_id_from_user_token(string $token, string $purpose) : int
{
    global $conn;
    $user_id = -1;
    $token_hash = hash('sha256', $token);
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, "SELECT user_id FROM user_tokens WHERE purpose = ? AND token_hash = ? AND expires_at > NOW() LIMIT 1");
        mysqli_stmt_bind_param($stmt, 'ss', $purpose, $token_hash);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($result && mysqli_num_rows($result) === 1) {
            $user_id = mysqli_fetch_assoc($result)['user_id'];
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching user ID from user token.', [
            'purpose' => $purpose,
            'token_hash_prefix' => substr($token_hash, 0, 8) . '...',
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $user_id;
}

function db_verify_user(int $userId) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'UPDATE users SET is_verified = 1 WHERE id = ?');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        return (mysqli_stmt_affected_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error verifying user.', [
            'user_id' => $userId,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_get_lyric_with_author(int $lyricId) : array
{
    global $conn;
    $stmt = null;
    $lyric = [];
    try {
        $stmt = mysqli_prepare($conn, 'SELECT lyrics.*, users.username AS author FROM lyrics JOIN users ON lyrics.user_id = users.id WHERE lyrics.id = ? LIMIT 1');
        mysqli_stmt_bind_param($stmt, 'i', $lyricId);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($result && mysqli_num_rows($result) === 1) {
            $lyric = mysqli_fetch_assoc($result);
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching lyric with author.', [
            'lyric_id' => $lyricId
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $lyric;
}

function db_update_profile(int $userId, array $updates, string $types, array $params) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'UPDATE users SET ' . implode(', ', $updates) . ' WHERE id = ?');
        $types .= 'i';
        $params[] = $userId;
        mysqli_stmt_bind_param($stmt, $types, ...$params);
        mysqli_stmt_execute($stmt);
        return (mysqli_stmt_affected_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error updating user profile.', [
            'user_id' => $userId,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}

function db_check_username_exists_exclude_user(string $username, int $excludeUserId) : bool
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT id FROM users WHERE username = ? AND id != ?');
        mysqli_stmt_bind_param($stmt, 'si', $username, $excludeUserId);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_store_result($stmt);
        return (mysqli_stmt_num_rows($stmt) > 0);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during username existence check excluding user.', [
            'username_attempt' => $username,
            'exclude_user_id' => $excludeUserId,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // Should not reach here
    return false;
}
