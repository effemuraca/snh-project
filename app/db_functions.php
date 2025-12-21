<?php

function db_refresh_session_user($userId)
{
    global $conn;
    $stmt = mysqli_prepare($conn, 'SELECT * FROM users WHERE id = ? LIMIT 1');
    if (!$stmt) {
        return;
    }
    mysqli_stmt_bind_param($stmt, 'i', $userId);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    if ($result && mysqli_num_rows($result) === 1) {
        $_SESSION['user'] = mysqli_fetch_assoc($result);
    }
    mysqli_stmt_close($stmt);
}

function db_create_verification_token($user_id)
{
    global $conn;
    for ($i = 0; $i < 3; $i++) {
        $token = bin2hex(random_bytes(32));
        $stmt = null;
        try {
            $stmt = mysqli_prepare($conn, 'INSERT INTO verification_token (user_id, token) VALUES (?, ?)');
            mysqli_stmt_bind_param($stmt, 'is', $user_id, $token);
            mysqli_stmt_execute($stmt);
            return $token;
        } catch (mysqli_sql_exception $e) {
            if ($e->getCode() !== 1062) {
                return false;
            }
        } finally {
            if ($stmt) {
                mysqli_stmt_close($stmt);
            }
        }
    }
    return false;
}

function db_delete_verification_token($token)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'DELETE FROM verification_token WHERE token = ?');
        mysqli_stmt_bind_param($stmt, 's', $token);
        mysqli_stmt_execute($stmt);
        return true;
    } catch (mysqli_sql_exception $e) {
        return false;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return false;
}

function db_get_user_by_email($email)
{
    global $conn;
    $stmt = null;
    $user = null;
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

function db_toggle_user_premium($userId)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'UPDATE users SET is_premium = 1 - is_premium WHERE id = ?');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        return true;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error toggling premium status.', ['user_id' => $userId]);
        return false;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function db_toggle_user_admin($userId)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'UPDATE users SET is_admin = 1 - is_admin WHERE id = ?');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        return true;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error toggling admin status.', ['user_id' => $userId]);
        return false;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function db_get_all_users()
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
        security_log('error', 'Error fetching users for admin panel.');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $users;
}

function db_get_lyrics($userId, $isPremium)
{
    global $conn;
    $lyrics = [];
    $lyricsStmt = null;
    try {
        if ($isPremium) {
            $lyricsStmt = mysqli_prepare($conn, 'SELECT lyrics.*, users.username FROM lyrics JOIN users ON lyrics.user_id = users.id ORDER BY lyrics.created_at DESC');
            mysqli_stmt_execute($lyricsStmt);
        } else {
            $lyricsStmt = mysqli_prepare($conn, 'SELECT lyrics.*, users.username FROM lyrics JOIN users ON lyrics.user_id = users.id WHERE (lyrics.is_premium = 0 OR lyrics.user_id = ?) ORDER BY lyrics.created_at DESC');
            mysqli_stmt_bind_param($lyricsStmt, 'i', $userId);
            mysqli_stmt_execute($lyricsStmt);
        }
        $lyricsResult = mysqli_stmt_get_result($lyricsStmt);
        while ($row = mysqli_fetch_assoc($lyricsResult)) {
            $lyrics[] = $row;
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error fetching lyrics for catalog.');
    } finally {
        if ($lyricsStmt) {
            mysqli_stmt_close($lyricsStmt);
        }
    }
    return $lyrics;
}

function db_get_audios($userId, $isPremium)
{
    global $conn;
    $audios = [];
    $audiosStmt = null;
    try {
        if ($isPremium) {
            $audiosStmt = mysqli_prepare($conn, 'SELECT audios.*, users.username FROM audios JOIN users ON audios.user_id = users.id ORDER BY audios.created_at DESC');
            mysqli_stmt_execute($audiosStmt);
        } else {
            $audiosStmt = mysqli_prepare($conn, 'SELECT audios.*, users.username FROM audios JOIN users ON audios.user_id = users.id WHERE (audios.is_premium = 0 OR audios.user_id = ?) ORDER BY audios.created_at DESC');
            mysqli_stmt_bind_param($audiosStmt, 'i', $userId);
            mysqli_stmt_execute($audiosStmt);
        }
        $audiosResult = mysqli_stmt_get_result($audiosStmt);
        while ($row = mysqli_fetch_assoc($audiosResult)) {
            $audios[] = $row;
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error fetching audios for catalog.');
    } finally {
        if ($audiosStmt) {
            mysqli_stmt_close($audiosStmt);
        }
    }
    return $audios;
}

function db_get_user_lyrics($userId)
{
    global $conn;
    $myLyrics = [];
    $lyricsStmt = null;
    try {
        $lyricsStmt = mysqli_prepare($conn, 'SELECT * FROM lyrics WHERE user_id = ? ORDER BY created_at DESC');
        mysqli_stmt_bind_param($lyricsStmt, 'i', $userId);
        mysqli_stmt_execute($lyricsStmt);
        $lyricsResult = mysqli_stmt_get_result($lyricsStmt);
        while ($row = mysqli_fetch_assoc($lyricsResult)) {
            $myLyrics[] = $row;
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error fetching lyrics for dashboard.', ['user_id' => $userId]);
    } finally {
        if ($lyricsStmt) {
            mysqli_stmt_close($lyricsStmt);
        }
    }
    return $myLyrics;
}

function db_get_user_audios($userId)
{
    global $conn;
    $myAudios = [];
    $audioStmt = null;
    try {
        $audioStmt = mysqli_prepare($conn, 'SELECT * FROM audios WHERE user_id = ? ORDER BY created_at DESC');
        mysqli_stmt_bind_param($audioStmt, 'i', $userId);
        mysqli_stmt_execute($audioStmt);
        $audioResult = mysqli_stmt_get_result($audioStmt);
        while ($row = mysqli_fetch_assoc($audioResult)) {
            $myAudios[] = $row;
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error fetching audios for dashboard.', ['user_id' => $userId]);
    } finally {
        if ($audioStmt) {
            mysqli_stmt_close($audioStmt);
        }
    }
    return $myAudios;
}

function db_get_audio_with_user($audioId)
{
    global $conn;
    $stmt = null;
    $audio = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT audios.*, users.username FROM audios JOIN users ON audios.user_id = users.id WHERE audios.id = ? LIMIT 1');
        mysqli_stmt_bind_param($stmt, 'i', $audioId);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($result && mysqli_num_rows($result) === 1) {
            $audio = mysqli_fetch_assoc($result);
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error fetching audio for download.', ['audio_id' => $audioId]);
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $audio;
}

function db_get_verified_user_by_email($email)
{
    global $conn;
    $stmt = null;
    $user = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT * FROM users WHERE email = ? AND is_verified = 1 LIMIT 1');
        mysqli_stmt_bind_param($stmt, 's', $email);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($result && mysqli_num_rows($result) === 1) {
            $user = mysqli_fetch_assoc($result);
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'User not found during login.', [
            'email' => $email,
        ]);
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $user;
}

function db_count_failed_logins($userId, $window)
{
    global $conn;
    $failed_attempts = 0;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, "SELECT COUNT(*) AS failed_attempts 
                                       FROM failed_login 
                                       WHERE user_id = ? AND 
                                             occurred_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)");
        mysqli_stmt_bind_param($stmt, 'ii', $userId, $window);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_bind_result($stmt, $failed_attempts);
        mysqli_stmt_fetch($stmt);
    } catch (mysqli_sql_exception $e) {
        // Handle exception
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $failed_attempts;
}

function db_count_failed_pwd_change($userId, $window)
{
    global $conn;
    $failed_attempts = 0;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, "SELECT COUNT(*) AS failed_attempts 
                                       FROM failed_password_change
                                       WHERE user_id = ? AND 
                                             occurred_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)");
        mysqli_stmt_bind_param($stmt, 'ii', $userId, $window);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_bind_result($stmt, $failed_attempts);
        mysqli_stmt_fetch($stmt);
    } catch (mysqli_sql_exception $e) {
        // Handle exception
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $failed_attempts;
}

function db_lock_user($userId, $lockUntil)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, "UPDATE users SET locked_until = ? WHERE id = ?");
        mysqli_stmt_bind_param($stmt, 'si', $lockUntil, $userId);
        mysqli_stmt_execute($stmt);
        return mysqli_stmt_affected_rows($stmt) > 0;
    } catch (mysqli_sql_exception $e) {
        return false;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function db_lock_user_pwd($userId, $lockUntil)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, "UPDATE users SET locked_pwd_until = ? WHERE id = ?");
        mysqli_stmt_bind_param($stmt, 'si', $lockUntil, $userId);
        mysqli_stmt_execute($stmt);
        return mysqli_stmt_affected_rows($stmt) > 0;
    } catch (mysqli_sql_exception $e) {
        return false;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function db_record_failed_login($userId)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'INSERT INTO failed_login (user_id) VALUES (?)');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
    } catch (mysqli_sql_exception $e) {
        // Handle exception
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function db_check_email_exists($email)
{
    global $conn;
    $stmtEmail = null;
    try {
        $stmtEmail = mysqli_prepare($conn, 'SELECT id FROM users WHERE email = ? LIMIT 1');
        mysqli_stmt_bind_param($stmtEmail, 's', $email);
        mysqli_stmt_execute($stmtEmail);
        mysqli_stmt_store_result($stmtEmail);
        return mysqli_stmt_num_rows($stmtEmail) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error during existent email check for registration.', [
            'email_attempt' => $email,
        ]);
        throw $e;
    } finally {
        if ($stmtEmail) {
            mysqli_stmt_close($stmtEmail);
        }
    }
}

function db_check_username_exists($username)
{
    global $conn;
    $stmtUser = null;
    try {
        $stmtUser = mysqli_prepare($conn, 'SELECT id FROM users WHERE username = ? LIMIT 1');
        mysqli_stmt_bind_param($stmtUser, 's', $username);
        mysqli_stmt_execute($stmtUser);
        mysqli_stmt_store_result($stmtUser);
        return mysqli_stmt_num_rows($stmtUser) > 0;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error during existent username check for registration.', [
            'username_attempt' => $username,
        ]);
        throw $e;
    } finally {
        if ($stmtUser) {
            mysqli_stmt_close($stmtUser);
        }
    }
}

function db_register_user($username, $email, $hashedPassword)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'INSERT INTO users (username, email, password, is_premium, is_admin, is_verified) VALUES (?, ?, ?, 0, 0, 0)');
        mysqli_stmt_bind_param($stmt, 'sss', $username, $email, $hashedPassword);
        mysqli_stmt_execute($stmt);
        return mysqli_insert_id($conn);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error during insert registered user into DB.', [
            'user' => $username,
            'email' => $email,
        ]);
        throw $e;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function db_get_password_reset_token($token)
{
    global $conn;
    $stmt = null;
    $row = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT id, user_id, created_at FROM password_reset_tokens WHERE token = ? LIMIT 1');
        mysqli_stmt_bind_param($stmt, 's', $token);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($result && mysqli_num_rows($result) > 0) {
            $row = mysqli_fetch_assoc($result);
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching password reset token.', []);
        throw $e;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $row;
}

function db_delete_password_reset_token($tokenId)
{
    global $conn;
    $delete = null;
    try {
        $delete = mysqli_prepare($conn, 'DELETE FROM password_reset_tokens WHERE id = ?');
        mysqli_stmt_bind_param($delete, 'i', $tokenId);
        mysqli_stmt_execute($delete);
        return mysqli_stmt_affected_rows($delete) > 0;
    } catch (Exception $e) {
        security_log('error', 'Failed to delete password reset token after use.', [
            'token_id' => $tokenId,
        ]);
        throw $e;
    } finally {
        if ($delete) {
            mysqli_stmt_close($delete);
        }
    }
}

function db_update_user_password($userId, $hashedPassword)
{
    global $conn;
    $update = null;
    try {
        $update = mysqli_prepare($conn, 'UPDATE users SET password = ? WHERE id = ?');
        mysqli_stmt_bind_param($update, 'si', $hashedPassword, $userId);
        mysqli_stmt_execute($update);
        return mysqli_stmt_affected_rows($update) > 0;
    } catch (Exception $e) {
        security_log('error', 'Database error updating password.', [
            'user_id' => $userId,
        ]);
        throw $e;
    } finally {
        if ($update) {
            mysqli_stmt_close($update);
        }
    }
}

function db_insert_audio($userId, $author, $title, $filePath, $isPremium)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'INSERT INTO audios (user_id, author, title, file_path, is_premium, created_at) VALUES (?, ?, ?, ?, ?, NOW())');
        mysqli_stmt_bind_param($stmt, 'isssi', $userId, $author, $title, $filePath, $isPremium);
        mysqli_stmt_execute($stmt);
        return true;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during audio upload.', ['user_id' => $userId]);
        throw $e;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function db_insert_lyric($userId, $author, $title, $content, $isPremium)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'INSERT INTO lyrics (user_id, author, title, content, is_premium, created_at) VALUES (?, ?, ?, ?, ?, NOW())');
        mysqli_stmt_bind_param($stmt, 'isssi', $userId, $author, $title, $content, $isPremium);
        mysqli_stmt_execute($stmt);
        return true;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during lyric upload.', ['user_id' => $userId]);
        throw $e;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function db_get_user_id_from_token($token)
{
    global $conn;
    $user_id = null;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn,
            "SELECT user_id FROM verification_token 
            WHERE token = ? AND expires_at > NOW()"
        );
        mysqli_stmt_bind_param($stmt, 's', $token);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);

        if ($row = mysqli_fetch_assoc($result)) {
            $user_id = $row['user_id'];
        }
    } catch (mysqli_sql_exception $e) {
        // Handle exception
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $user_id;
}

function db_verify_user($userId)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'UPDATE users SET is_verified = 1 WHERE id = ?');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        return mysqli_stmt_affected_rows($stmt) > 0;
    } catch (mysqli_sql_exception $e) {
        return false;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function db_get_lyric_with_user($lyricId)
{
    global $conn;
    $stmt = null;
    $lyric = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT lyrics.*, users.username FROM lyrics JOIN users ON lyrics.user_id = users.id WHERE lyrics.id = ? LIMIT 1');
        mysqli_stmt_bind_param($stmt, 'i', $lyricId);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($result && mysqli_num_rows($result) === 1) {
            $lyric = mysqli_fetch_assoc($result);
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error fetching lyric for view.', ['lyric_id' => $lyricId]);
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $lyric;
}

function db_update_profile($userId, $updates, $types, $params)
{
    global $conn;
    $sql = 'UPDATE users SET ' . implode(', ', $updates) . ' WHERE id = ?';
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, $sql);
        $types .= 'i';
        $params[] = $userId;
        mysqli_stmt_bind_param($stmt, $types, ...$params);
        mysqli_stmt_execute($stmt);
        return true;
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Profile update exception.', ['user_id' => $userId, 'error' => $e->getMessage()]);
        throw $e;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

function db_check_username_exists_exclude_user($username, $excludeUserId)
{
    global $conn;
    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT id FROM users WHERE username = ? AND id != ?');
        mysqli_stmt_bind_param($stmt, 'si', $username, $excludeUserId);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_store_result($stmt);
        return mysqli_stmt_num_rows($stmt) > 0;
    } catch (mysqli_sql_exception $e) {
        throw $e;
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}
