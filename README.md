# FWM Security Shield

Security headers, two-factor login, custom login URL, reCAPTCHA, login lockouts, one-click SSL fix and update control for WordPress. By [Fix WP Malware](https://fixwpmalware.com/).

## Releasing a new version

1. Change the version in `fwm-security-shield.php` (both the `Version:` header and `FWMSS_VER`) and `Stable tag:` in `readme.txt`. Add a changelog entry.
2. Upload the changed files to this repository.
3. Releases > Draft a new release > tag `v1.2.3` (same number) > Publish.

GitHub Actions then builds two zips and attaches them to the release:

- `fwm-security-shield-client.zip`: install this on client sites. It updates itself from this repository's releases.
- `fwm-security-shield-wporg.zip`: the WordPress.org version.

After WordPress.org approves the plugin, add the repository secrets `SVN_USERNAME` (your WordPress.org username) and `SVN_PASSWORD` (the SVN password from your WordPress.org profile). From then on every release is also uploaded to WordPress.org.

The repository must be **public**, so client sites can download the release.
