CREATE DATABASE IF NOT EXISTS music_hub;
USE music_hub;

SET GLOBAL event_scheduler = ON;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    is_premium TINYINT(1) NOT NULL DEFAULT 0,
    is_admin TINYINT(1) NOT NULL DEFAULT 0,
    is_verified TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    locked_until DATETIME DEFAULT NULL,
    locked_pwd_until DATETIME DEFAULT NULL
);

CREATE EVENT IF NOT EXISTS unverified_users_cleaner
ON SCHEDULE EVERY 10 MINUTE
STARTS CURRENT_TIMESTAMP
DO
    DELETE FROM users WHERE is_verified = 0 AND created_at < NOW() - INTERVAL 10 MINUTE;

CREATE TABLE IF NOT EXISTS lyrics (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    title VARCHAR(255) NOT NULL,
    content TEXT NOT NULL,
    is_premium TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY unique_lyrics_author_title (user_id, title),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audios (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    title VARCHAR(255) NOT NULL,
    is_premium TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY unique_audios_author_title (user_id, title),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS failed_login (
    user_id INT NOT NULL,
    occurred_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, occurred_at),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE EVENT IF NOT EXISTS failed_login_cleaner
ON SCHEDULE EVERY 1 HOUR
STARTS CURRENT_TIMESTAMP
DO
    DELETE FROM failed_login WHERE occurred_at < NOW() - INTERVAL 1 HOUR;

CREATE TABLE IF NOT EXISTS failed_password_change (
    user_id INT NOT NULL,
    occurred_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, occurred_at),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE EVENT IF NOT EXISTS failed_password_change_cleaner
ON SCHEDULE EVERY 1 HOUR
STARTS CURRENT_TIMESTAMP
DO
    DELETE FROM failed_password_change WHERE occurred_at < NOW() - INTERVAL 1 HOUR;

CREATE TABLE IF NOT EXISTS user_tokens (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    purpose ENUM('verify_registration', 'reset_password') NOT NULL,
    token_hash CHAR(64) NOT NULL,
    expires_at DATETIME NOT NULL,
    UNIQUE KEY uniq_user_purpose (user_id, purpose),
    UNIQUE KEY uniq_token_hash (token_hash),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE EVENT IF NOT EXISTS delete_expired_user_tokens
ON SCHEDULE EVERY 1 HOUR
DO
    DELETE FROM user_tokens
    WHERE expires_at < NOW() - INTERVAL 1 HOUR;

-- Common user: pwd = B1!bbbbbbb
INSERT INTO users (username, email, password, is_premium, is_admin, is_verified)
VALUES ('user', 'user@musichub.com', '$argon2id$v=19$m=65536,t=4,p=1$OENITk1Vd3gwekVIdFh6VA$LyKjUIErojChzhgWWdtTvuOkxV7zJXsFfT7QHFNRvaQ', 
        0, 0, 1);

-- Premium user: pwd = C1!ccccccc
INSERT INTO users (username, email, password, is_premium, is_admin, is_verified)
VALUES ('premium', 'premium@musichub.com', '$argon2id$v=19$m=65536,t=4,p=1$WTBJTFpFVlE3TjB2MHU4ag$b4zRb4hJdxlO4eiGS0lJDH0IhEOkhkQo6+eb72PzTUc', 
        1, 0, 1);

-- Admin user: pwd = D1!ddddddd
INSERT INTO users (username, email, password, is_premium, is_admin, is_verified)
VALUES ('admin', 'admin@musichub.com', '$argon2id$v=19$m=65536,t=4,p=1$TDNJc3ZWTzM5M09RZXJYRA$P8D1ZHO3N2yo1tsTjUsFR1MHTMvr+8RfqRIg0TvnsoE', 
        0, 1, 1);
