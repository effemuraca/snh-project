<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

$user = require_login();

// Serve audio file download if authorized.
function process_download()
{
    global $user;

    try {
        // Validate audio ID.
        $id = sanitize_int_id($_GET['id'] ?? null);
        if (!$id) {
            throw new InternalException('error', 'Invalid audio id.', [
                'user_id' => $user['id'],
                'requested_id' => $_GET['id'] ?? 'null',
            ]);
        }

        $audio = db_get_audio_with_author($id);

        if (!$audio) {
            throw new InternalException('error', 'Missing audio.', [
                'user_id' => $user['id'],
                'audio_id' => $id,
            ]);
        }
        if (!$user['is_admin'] && ($audio['is_premium'] && !$user['is_premium']) && $audio['user_id'] !== $user['id']) {
            throw new InternalException('error', 'Unauthorized access to premium audio.', [
                'user_id' => $user['id'],
                'audio_id' => $audio['id'],
            ]);
        }

        $physicalPath = UPLOAD_DIR . $audio['id'] . '.mp3';
        $realPath = realpath($physicalPath);

        if (!file_exists($realPath)) {
            throw new InternalException('error', 'Audio file missing on disk.', [
                'user_id' => $user['id'],
                'audio_id' => $audio['id'],
                'expected_path' => $physicalPath,
            ]);
        }
        
        // Generate safe filename.
        $safeAuthor = sanitize_filename_for_download($audio['author']);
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
        // Continue to error page.
    } catch (InternalException $e) {
        security_log($e->getLogType(), $e->getLogMessage(), $e->getLogContext());
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during audio download.', [
            'user_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error during audio download.', [
            'user_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    }
    redirect_to('error.php');
}

process_download();
?>
