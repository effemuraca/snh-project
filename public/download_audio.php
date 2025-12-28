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
            redirect_to('error.php');
        }
        if ((int)$audio['is_premium'] === 1 && (int)$user['is_premium'] !== 1 && (int)$audio['user_id'] !== (int)$user['id']) {
            // FIX: Use redirect instead of die to avoid leaking sensitive info
            security_log('warning', 'Blocked unauthorized premium audio download.', [
                'user_id' => $user['id'],
                'audio_id' => $audio['id'],
            ]);
            redirect_to('error.php');
        }
        $storedFilename = $audio['filename'] ?? $audio['file_name'];
        $targetPath = UPLOAD_DIR . $storedFilename;
        
        // FIX: Prevent Path Traversal
        $realPath = realpath($targetPath);
        $baseDir = realpath(UPLOAD_DIR);
        
        if ($realPath === false || strpos($realPath, $baseDir) !== 0) {
             security_log('warning', 'Path traversal attempt blocked.', [
                'user_id' => $user['id'],
                'requested_file' => $storedFilename,
                'resolved_path' => $realPath,
            ]);
            redirect_to('error.php');
        }

        if (!file_exists($realPath)) {
            // FIX: Use redirect instead of die to avoid leaking sensitive info
            security_log('warning', 'Download requested but file missing on disk.', [
                'user_id' => $user['id'],
                'audio_id' => $audio['id'],
                'file_path' => $realPath,
                'requested_file' => $storedFilename,
            ]);
            redirect_to('error.php');
        }
        security_log('info', 'Audio download served.', [
            'user_id' => $user['id'],
            'audio_id' => $audio['id'],
            'title' => $audio['title'] ?? 'unknown',
        ]);
        // Determine a user-friendly filename for download
        $downloadName = basename($realPath);
        if (preg_match('/^[0-9]+_(.+)$/u', $downloadName, $m)) {
            $downloadName = $m[1];
        }
        
        header('Content-Type: audio/mpeg');
        header('Content-Length: ' . filesize($realPath));
        header('Content-Disposition: attachment; filename="' . $downloadName . '"; filename*=UTF-8\'\'' . rawurlencode($downloadName));
        readfile($realPath);
        exit;
    } catch (Exception $e) {
        security_log('error', 'Unhandled error during audio download.', [
            'user_id' => $user['id'],
            'audio_id' => $id,
            'error' => $e->getMessage(),
        ]);
        redirect_to('error.php');
    }
}

process_download();
?>
