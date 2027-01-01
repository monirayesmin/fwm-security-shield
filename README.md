# FWM Security

Free WordPress security plugin by [Fix WP Malware](https://fixwpmalware.com/): malware scanner, firewall, security headers, two-factor login (Google Authenticator), custom login URL, reCAPTCHA, login lockouts, one-click SSL fix, database URL replace, update control and WordPress hardening.

## Download

**[Download the latest version](https://github.com/monirayesmin/fwm-security-shield/releases/latest/download/fwm-security-shield-client.zip)**

Install it in WordPress: Plugins > Add New > Upload Plugin. After that, new versions show up as normal WordPress updates.

## Two versions from one source

`bin/build.sh` makes the client zip and the WordPress.org zip. Code between `@client-only-start` and `@client-only-end` is removed from the WordPress.org zip, and so are the files named in that script: WordPress.org does not allow update control or data from other servers.

## Releasing a new version

1. Change the version in `fwm-security-shield.php` (the `Version:` header and `FWMSS_VER`) and `Stable tag:` in `readme.txt`. Add a changelog entry.
2. Upload the changed files to this repository.
3. Releases > Draft a new release > tag `v1.2.3` (same number) > Publish.

GitHub Actions checks the version numbers, builds `fwm-security-shield-client.zip`, the update info and the checksums of the plugin files, and attaches them to the release. Every site with the plugin then sees the update.

The repository must stay **public**, so sites can download updates.

Optional, later: to also publish on WordPress.org, add the repository secrets `SVN_USERNAME` and `SVN_PASSWORD`.

## What the client version loads from GitHub

The version from this page (not the WordPress.org one) also loads updates, the checksums of its own files, the malware pattern list (`signatures/`) and the DB-IP country database (`geo/`, CC BY 4.0) from this repository. The site address is not part of the update request.
