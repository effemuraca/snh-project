# Music Hub

Simple PHP/MySQL platform for musicians to share lyrics and MP3 files, manage premium content, and handle basic account workflows.

## Requirements

- PHP 8+
- MySQL 5.7+
- SMTP-ready PHP `mail()` setup

## Setup

1. Create the database and tables:

```sql
SOURCE db.sql;
```

2. Adjust database credentials and base URL in `app/config.php`.

3. Install dependencies (required for logging):

```bash
php composer.phar install
```

4. Serve the `public` directory with PHP:

```powershell
php -S localhost:8000 -t c:\Users\ferdi\Documents\GitHub\snh-project\public
```

## Features

- User registration, login, logout
- Password reset via email tokens
- Lyrics publishing with premium flag
- MP3 uploads stored under `uploads/audio`
- Catalog with premium filtering
- Admin panel for toggling premium/admin roles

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
uploads/
  audio/

db.sql
README.md
```
## Default Flow

1. Register via `public/register.php`.
2. Login and access `public/dashboard.php`.
3. Upload lyrics or MP3s and browse `public/catalog.php`.
4. Use `public/admin_users.php` as an administrator to change roles.
