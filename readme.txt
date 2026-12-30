=== FWM Security – Malware Scanner, Login Protection & 2FA ===
Contributors: fixwpmalware
Tags: security, malware scanner, firewall, two-factor, login
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.6.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Malware scanner, firewall with country blocking, two-factor login, custom login URL, reCAPTCHA, login lockouts, SSL fix and update control.

== Description ==

FWM Security is a free WordPress security plugin that brings the fixes we apply by hand on hacked and unsafe WordPress sites into one simple settings screen. Every option can be switched on or off on its own.

= Malware scanner =
* Compares WordPress core and wordpress.org plugins with their official checksums.
* Scans themes, premium plugins, uploads and .htaccess files for malware code, web shells and backdoors.
* Checks every database table for injected scripts, spam and new administrator accounts.
* Tells real malware code apart from articles, documentation and code examples that only talk about it.
* Click a result to see the details, view the file as plain text, mark it as safe or ignore it. A safe result comes back when the file changes.
* Shows new administrator accounts, also accounts that malware hides from the Users screen.
* Checks its own files, and lists files it could not check.
* Report only: it never changes or deletes anything. Download the report as a text file.

= Firewall =
* Country blocking on the login page or the whole site, using Cloudflare or the free DB-IP IP to Country Lite database (CC BY 4.0, https://db-ip.com).
* Blocks SQL injection, script injection, file access and code injection attempts, plus .env, .git and backup file probes.
* Blocks hacking tools such as sqlmap, WPScan and Nikto.
* IP block and allow lists, a blocked visitor log and a safety lock that stops you from blocking yourself.

= Security headers =
* HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy.
* Removes the X-Powered-By header.
* Written to .htaccess on Apache and LiteSpeed, or sent by WordPress on other servers.

= Login protection =
* Custom login URL: hides wp-login.php and /wp-admin/ from visitors who are not logged in. They see your site's own 404 page, a page you choose or the home page.
* Google reCAPTCHA v2 on the login, lost password and registration forms, contact forms (Contact Form 7, WPForms, Fluent Forms and Forminator) and comments (optional, uses your own keys).
* Shortcode `[fwm_recaptcha]` puts the reCAPTCHA box exactly where you want it inside a form.
* Login lockouts that get longer: by default 3 wrong logins = 5 minutes, 3 more = 15 minutes, 3 more = 60 minutes.
* The login page shows how many wrong attempts are left and how long a block lasts.
* Lockout log, manual unlock, IP whitelist and optional email alerts.

= Two-factor login (2FA) =
* Works with Google Authenticator, Microsoft Authenticator, Authy, 2FAS and any TOTP app.
* Each user sets it up on their profile by scanning a QR code. Nothing is sent to an outside service.
* Require it for chosen roles: those users set it up at their next login.
* 10 one-time backup codes, protection against reused codes, and a limit of 5 wrong codes per login.
* Admins can reset two-factor for any user. Emergency switch: `define( 'FWMSS_DISABLE_2FA', true );`

= SSL & HTTPS =
* One-click SSL fix: checks the certificate, updates http:// links in the database, switches the site address to https and turns on the redirect.
* Choose the redirect method: no redirect, 301 PHP redirect (every server) or 301 .htaccess redirect (Apache and LiteSpeed).
* Mixed content fixer: rewrites http:// links to your own site as https:// while pages load.
* Works behind proxies, CDNs and Cloudflare without redirect loops.
* Update site address (URL): replace any old URL with a new one across the whole database. Works with any page builder (Elementor, Divi, WPBakery, Beaver Builder, Bricks, Oxygen, the block editor) and is safe for serialized data and JSON. Includes a test run that changes nothing.

= Update control =
* Allow or block updates for WordPress core, each plugin and each theme.
* Block all plugin or all theme updates with one switch.
* Turn WordPress's own auto-update on or off for each item.
* Blocked items show no update in WordPress and are never auto-updated.

= Hardening =
* Block XML-RPC, hide the WordPress version, hide the REST API user list, block author scans.
* Block readme.html, license.txt and wp-config-sample.php.
* Block PHP files in the uploads folder, turn off directory listing.
* Turn off the theme and plugin file editor and application passwords.

== Installation ==

1. Upload the plugin through Plugins > Add New > Upload Plugin, or install it from the plugin directory.
2. Activate it.
3. Go to FWM Security in the admin menu and click "Apply recommended settings", or set each option yourself.

== Frequently Asked Questions ==

= I set a custom login URL and forgot it. How do I get back in? =
Add this line to wp-config.php:
`define( 'FWMSS_DISABLE_LOGIN_URL', true );`
Or rename the folder wp-content/plugins/fwm-security-shield by FTP or your hosting file manager.

= The scanner reports something I know. What do I do? =
Open the result and click "It's safe". It moves to Safe Results and is not reported again until the file or text changes. "Always ignore" hides it even when it changes.

= How do I use the reCAPTCHA shortcode? =
Add your keys under Login Protection > reCAPTCHA, then paste `[fwm_recaptcha]` in the form: in the form editor of Contact Form 7, in a field description in WPForms, or in an HTML field in Fluent Forms and Forminator. The answer is always checked on your server.

= How do I check the reCAPTCHA in my own form code? =
Print the box with `do_shortcode( '[fwm_recaptcha]' )` inside the form, and add this line where the form is handled:
`if ( ! fwm_recaptcha_verify() ) { wp_die( 'Please confirm you are not a robot.' ); }`

= I lost my phone and my backup codes. =
Add `define( 'FWMSS_DISABLE_2FA', true );` to wp-config.php, log in, turn two-factor off on your profile, then remove the line and set it up again.

= Should I make a backup before the SSL fix or URL replace? =
Yes. Both change links in your database. Make a full database backup first, and use the test run to see how many links will change.

= The SSL check fails, but my site opens fine on https. =
Some hosts do not let a site call itself. If the https address shows a padlock in your browser, you can continue anyway.

= Does it work with caching plugins? =
Yes. After saving, the plugin clears LiteSpeed Cache, WP Rocket, W3 Total Cache and WP Super Cache when they are active.

== External services ==

= Google reCAPTCHA =
Used to tell humans and bots apart on the login, lost password, registration, contact and comment forms. It is off by default and only runs after you turn it on and enter your own reCAPTCHA keys.

* When a visitor opens one of those forms, the reCAPTCHA script is loaded from google.com.
* When the form is sent, the reCAPTCHA response token, your secret key and the visitor's IP address are sent to https://www.google.com/recaptcha/api/siteverify to check the answer.

Google's terms of service: https://policies.google.com/terms
Google's privacy policy: https://policies.google.com/privacy

= WordPress.org =
When you start a malware scan, the plugin loads the official checksums of WordPress and of your wordpress.org plugins, this plugin included. It sends the WordPress version and language to api.wordpress.org, and the names and versions of those plugins to downloads.wordpress.org.
Privacy policy: https://wordpress.org/about/privacy/

= Your own site and Fix WP Malware =
The SSL check in the one-click fix sends one request from your site to its own https address. No data goes to anyone else.

The "Check SSL" button on the SSL & HTTPS screen is a plain link that opens https://fixwpmalware.com/ssl-certificate-checker/ with your site address in a new tab. Nothing is sent unless you click it.

The "Get this fixed" and "Get a full scan" buttons are plain links to fixwpmalware.com. Nothing is sent unless you click them.

The "Test this site with the free scanner" button on the plugin's overview screen is a plain link that opens https://fixwpmalware.com/free-website-security-scan/ with your site address in a new tab. Nothing is sent unless you click it.

== Credits ==

QR codes are drawn in the browser with qrcode-generator by Kazuhiko Arase (MIT license), included as assets/qrcode.js.

== Screenshots ==

1. Malware scan with results that open on a click.
2. Details of a result: view the file, mark it as safe or ignore it.
3. A clean site.
4. reCAPTCHA settings with the shortcode.
5. Overview with security score and recommended settings.
6. Firewall with country blocking.
7. SSL & HTTPS: one-click SSL fix, redirect and mixed content fixer.
8. Hardening options.

== Changelog ==

= 1.6.4 =
* Malware scan: script files of your own site with a version in the address, such as script.js?v=2, are no longer reported as a script from another site.

= 1.6.3 =
* Malware scan: the scan keeps running when you open another tab or close the page. Come back any time to see how far it is.
* Malware scan: the other tabs of the plugin show the progress and tell you when the scan has finished.
* Malware scan: new Stop scan button.
* Malware scan: fewer false alarms. A script file loaded from your own site is no longer reported as a script from another site. The file itself is still checked.

= 1.6.2 =
* Fixed: after changing the login address, some admin pages (for example Elementor Submissions) could still show "page not found" after you logged in, because the browser remembered the block. Blocked pages are no longer remembered.
* Custom login URL: blocked visitors see your site's own 404 page at the address they typed. It is found automatically.
* Custom login URL: new choice to send blocked visitors to a page you choose.
* Update control: new Auto-update button for WordPress, each plugin and each theme. It uses WordPress's own setting.

= 1.6.1 =
* Malware scan: fewer false alarms. The Wordfence rule file, saved records of the Novamira AI plugin and the warning texts of security tools are no longer reported as malware.
* Malware scan: skipped log and cache tables now show as one short line. "View list" opens the names.
* Deleting one copy of the plugin no longer removes the settings and two-factor login of the other copy (GitHub and WordPress.org versions).
* A notice shows when two copies of the plugin are active. Only one of them runs.

= 1.6.0 =
* Security: closed a way to skip the two-factor step for someone who already knows the password. Please update if you use two-factor login.
* Security: pop-up (AJAX) logins can no longer skip two-factor login.
* Malware scan: far fewer false alarms. Articles, documentation, code examples and character tables are no longer reported as malware.
* Malware scan: finds more. Malware in .phtml, .phar and similar files in uploads, in cache and backup folders, code hidden with comments, administrators hidden by malware, and changes to this plugin's own files.
* Malware scan: new Safe Results tab. "It's safe" hides a result until the file or text changes.
* Malware scan: results open on a click, with plain explanations, a read-only file viewer, filters and Undo.
* Malware scan: "I know this account" for new administrators. You are warned again when the username or email changes.
* Malware scan: the circle shows only "Clean", or yellow when there is nothing critical. Files that could not be checked are listed.
* Fix: the scan did not start on servers without GLOB_BRACE, such as Alpine Linux.
* New: shortcode [fwm_recaptcha] for the reCAPTCHA box, and fwm_recaptcha_verify() for custom coded forms.
* New: reCAPTCHA for Fluent Forms and Forminator. The box resets after a failed submit in all supported forms.
* Elementor Pro forms: sites that already used our reCAPTCHA there keep it. New sites use Elementor Pro's own reCAPTCHA.
* Update checks no longer send the site address.

= 1.5.0 =
* Malware scan: Results Found and Ignored Results tabs. Ignore a result until it changes, or always. Restore it any time.
* Malware scan: large databases are scanned in small parts, log and cache tables are skipped, and slow queries are stopped, so big WooCommerce sites no longer show a JSON error.
* Malware scan: clear error message when the server stops a step.
* Firewall: whole-site country blocking now works with page caches (LiteSpeed, WP Super Cache and others).
* Firewall: this server's own requests are never blocked by country rules, so WooCommerce background tasks keep working.
* Notices from other plugins now show below the header and are easy to read.
* New tab order: Overview, Malware Scan, Firewall, Login Protection, Hardening, Security Headers, SSL and Updates. Blocked IPs moved into Login Protection.

= 1.4.4 =
* Malware scan: guard index.php files that hold only plain text (like All-in-One WP Migration's "Kangaroos cannot jump here") are no longer reported.
* New logo style: the shield inside a green ring in the settings header, and a white menu icon that refreshes in every browser.
* "By Fix WP Malware", "Visit plugin site" and "View details" now open the plugin page on fixwpmalware.com.

= 1.4.3 =
* Malware scan: empty index.php files that plugins add to stop folder listing ("Silence is golden") are no longer reported. They are still reported if they contain any code.
* Clearer logo: white menu icon and the logo on a white badge in the settings header.

= 1.4.2 =
* Fix: default themes and plugins that came with WordPress (like Twenty Twenty-Five) are no longer reported as changed core files after they update. They are scanned for malware code instead.

= 1.4.1 =
* Security: search engine bot check now also confirms IPv6 addresses by forward DNS, so a fake reverse DNS name cannot get past country blocking.
* Security: IP block and allow lists match every IPv6 spelling of an address.
* Security: firewall rules rewritten so long crafted URLs cannot slow them down or slip past them.
* Security: the firewall log is written at most once per second, so attack floods cannot overload the database.
* Security: malware scan work files get random names, and only plain table and column names are used in scan queries.
* reCAPTCHA box is also added to Elementor forms that have no standard submit field.

= 1.4.0 =
* New name: FWM Security – Malware Scanner, Login Protection & 2FA, with the Fix WP Malware logo.
* New: Malware Scan tab. Checks WordPress core and wordpress.org plugins against their official checksums, scans themes, other plugins and uploads for malware code, and checks every database table. Report only, nothing is changed.
* New: Firewall tab with country blocking (Cloudflare or the free DB-IP database), attack request rules, bad bot blocking, IP block and allow lists and a blocked log.
* New: reCAPTCHA on contact forms (Elementor Pro Forms, Contact Form 7, WPForms) and the comment form.

= 1.3.3 =
* Dashboard > Updates and its "Check again" button now show a new release right away.

= 1.3.2 =
* Security: fixed a way to log in through wp-login.php while the custom login URL was on.
* Security: options.php, customize.php and wp-signup.php no longer reveal the custom login URL.
* Security: XML-RPC logins are refused for accounts that use two-factor login.
* Security: wrong two-factor codes now count toward the IP lockout, and an account pauses for 15 minutes after 10 wrong codes.
* Security: Cloudflare and proxy IP headers are only trusted when the request really comes through Cloudflare or a private proxy.
* Security: usernames are also hidden from the users sitemap and oEmbed data.
* Turning on two-factor logs out your other sessions.
* Multisite: the URL replace tool is limited to super admins and to the current site's tables.

= 1.3.1 =
* Update checks no longer use the GitHub API, so sites on shared servers are not hit by its rate limit.

= 1.3.0 =
* New: two-factor login with authenticator apps, backup codes and required roles.
* New: sub-menus in the Login Protection and Updates tabs.

= 1.2.0 =
* New: Updates tab to allow or block updates for WordPress core, each plugin and each theme.
* New: choose the HTTPS redirect method (PHP or .htaccess).
* New: login page shows wrong attempts left and the block time, even when another plugin rewrites login errors.
* "Check SSL" now opens the free SSL certificate checker.
* Fix: "Apply recommended settings" no longer turns off the HTTPS settings.

= 1.1.0 =
* New: SSL & HTTPS tab with one-click SSL fix, http to https redirect, mixed content fixer and proxy/Cloudflare detection.
* New: Update site address (URL) tool for the whole database, safe for serialized data, JSON and all page builders, with a test run.
* .htaccess rules now go at the top of the file and use the WordPress filesystem API.

= 1.0.0 =
* First release.

== Upgrade Notice ==

= 1.6.4 =
The malware scan keeps running when you leave the page, and there are fewer false alarms.

= 1.6.3 =
The malware scan keeps running when you leave the page, and there are fewer false alarms.

= 1.6.2 =
Fixes admin pages that showed "page not found" after login when the login address was changed. Adds an auto-update button.

= 1.6.1 =
Fewer false alarms in the malware scan and a cleaner result screen.

= 1.6.0 =
Security fix for two-factor login, fewer false alarms in the malware scan and a reCAPTCHA shortcode. Please update.

= 1.3.0 =
Adds two-factor login.

= 1.2.0 =
Adds update control and a choice of redirect method.

= 1.1.0 =
Adds the one-click SSL fix and the database URL replace tool.
