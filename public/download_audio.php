<?php
require __DIR__ . '/../app/bootstrap.php';
$user = require_login();

function process_download() {
    global $user;
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $id = sanitize_int_id($_GET['id'] ?? null);
    if (!$id) {
        security_log('warning', 'Download attempt with invalid audio id.', [
            'user_id' => $user['id'],
        ]);
        redirect_to('error.php');
    }

    try {
        $audio = db_get_audio_with_user($id);

        if (!$audio) {
            security_log('warning', 'Download attempt for missing audio record.', [
                'user_id' => $user['id'],
                'audio_id' => $id,
            ]);
            throw new Exception('Audio not found.');
        }
        if (!$user['is_admin'] && ($audio['is_premium'] && !$user['is_premium']) && $audio['user_id'] !== $user['id']) {
            // FIX: Use redirect instead of die to avoid leaking sensitive info
            security_log('warning', 'Blocked unauthorized premium audio download.', [
                'user_id' => $user['id'],
                'audio_id' => $audio['id'],
            ]);
            throw new Exception('Unauthorized access to premium audio.');
        }

        $physicalPath = UPLOAD_DIR . $audio['id'] . '.mp3';
        $realPath = realpath($physicalPath);

        if (!file_exists($realPath)) {
            // FIX: Use redirect instead of die to avoid leaking sensitive info
            security_log('error', 'Download requested for existing audio but file missing on disk.', [
                'user_id' => $user['id'],
                'audio_id' => $audio['id'],
                'expected_path' => $physicalPath
            ]);
            throw new Exception('Audio file missing.');
        }
        
        $safeAuthor = sanitize_filename_for_download($audio['author'] ?? $audio['username']);
        $safeTitle = sanitize_filename_for_download($audio['title']);
        $downloadFilename = "{$safeAuthor}_{$safeTitle}.mp3";

        security_log('info', 'Audio download served.', [
            'user_id' => $user['id'],
            'audio_id' => $audio['id'],
            'served_as' => $downloadFilename,
        ]);

        header('Content-Type: audio/mpeg');
        header('Content-Length: ' . filesize($realPath));
        header('Content-Disposition: attachment; filename="' . $downloadFilename . '"; filename*=UTF-8\'\'' . rawurlencode($downloadFilename));
        readfile($realPath);
        exit;
    } catch (Exception $e) {
        redirect_to('error.php');
    }
}

process_download();
?>
