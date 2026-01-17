# Music Hub

Music Hub is a PHP/MySQL platform where users can share lyrics and MP3 demos, manage premium content, and complete secure account workflows.

## Requirements

- PHP 8.0+
- MySQL 5.7+ (event scheduler enabled)
- PHP `mail()` configured for outbound email

## Setup

1. Create the database and tables:

```sql
SOURCE db.sql;
```

2. Adjust configuration in `app/config.php` or provide environment variables:
  - `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME`
  - `BASE_URL` (optional, auto-detected when missing)
  - `FORCE_HTTPS`, `HSTS_MAX_AGE`, `HSTS_INCLUDE_SUBDOMAINS`

3. Install dependencies (required for security logging):

```bash
php composer.phar install
```

4. Serve the `public` directory with PHP:

```powershell
php -S localhost:8000 -t c:\Users\ferdi\Documents\GitHub\snh-project\public
```

## Features

- Registration with email verification
- Login/logout with lockout after repeated failures
- Password reset via expiring email tokens
- Lyrics publishing with premium flag
- MP3 uploads stored under `uploads/audio` (stored as `<audio_id>.mp3`)
- Catalog with premium filtering and author attribution
- Profile page to update username and password
- Admin panel for toggling premium and admin roles
- Security logging via Monolog when installed

## Structure

```
app/
  bootstrap.php
  config.php
partials/
  head.php
  nav.php
  footer.php
public/
  assets/
    css/style.css
    js/main.js
  index.php
  login.php
  register.php
  forgot_password.php
  reset_password.php
  logout.php
  dashboard.php
  upload_lyric.php
  upload_audio.php
  view_lyric.php
  catalog.php
  download_audio.php
  admin_users.php
  profile.php
  verify_registration.php
  error.php
uploads/
  audio/

db.sql
README.md
```
## Default Flow

1. Register via `public/register.php`.
2. Verify the account using the emailed link (`public/verify_registration.php`).
3. Login and access `public/dashboard.php`.
4. Upload lyrics or MP3s and browse `public/catalog.php`.
5. Manage profile updates from `public/profile.php`.
6. Use `public/admin_users.php` as an administrator to change roles.

## Security Notes

- Sessions use secure, HTTP-only cookies with SameSite=Strict.
- CSRF protection is required for state-changing POST actions.
- Passwords are hashed with Argon2id.
- Premium content is restricted to premium users, admins, or the owner.
