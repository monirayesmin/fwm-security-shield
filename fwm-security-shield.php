<?php
/**
 * Plugin Name:       FWM Security Shield
 * Plugin URI:        https://fixwpmalware.com/
 * Description:       Security headers, custom login URL, Google reCAPTCHA, smart login lockouts, two-factor login, one-click SSL fix, update control and WordPress hardening. Built by Fix WP Malware.
 * Version:           1.3.1
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Fix WP Malware
 * Author URI:        https://fixwpmalware.com/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       fwm-security-shield
 */

if ( ! defined( 'ABSPATH' ) ) { exit; }

define( 'FWMSS_VER', '1.3.1' );
define( 'FWMSS_FILE', __FILE__ );
define( 'FWMSS_DIR', plugin_dir_path( __FILE__ ) );
define( 'FWMSS_URL', plugin_dir_url( __FILE__ ) );

final class FWMSS {
	const OPT = 'fwmss_settings';

	private static $opts = null;

	public static function defaults() {
		return array(
			// Security headers.
			'hdr_enable'       => 1,
			'hdr_hsts'         => 1,
			'hdr_hsts_age'     => 31536000,
			'hdr_hsts_sub'     => 0,
			'hdr_csp'          => 1,
			'hdr_csp_value'    => "upgrade-insecure-requests; frame-ancestors 'self'",
			'hdr_xfo'          => 1,
			'hdr_nosniff'      => 1,
			'hdr_referrer'     => 1,
			'hdr_permissions'  => 1,
			'hdr_poweredby'    => 1,
			'hdr_mode'         => 'auto', // auto | php | htaccess.

			// Custom login URL.
			'login_url_enable' => 0,
			'login_slug'       => '',
			'login_block'      => '404', // 404 | home.

			// reCAPTCHA v2.
			'cap_enable'       => 0,
			'cap_site'         => '',
			'cap_secret'       => '',
			'cap_login'        => 1,
			'cap_lost'         => 1,
			'cap_register'     => 1,

			// Login limiter.
			'lim_enable'       => 1,
			'lim_t1_attempts'  => 3,
			'lim_t1_minutes'   => 5,
			'lim_t2_attempts'  => 3,
			'lim_t2_minutes'   => 15,
			'lim_t3_attempts'  => 3,
			'lim_t3_minutes'   => 60,
			'lim_reset_hours'  => 24,
			'lim_generic'      => 1,
			'lim_notify'       => 0,
			'lim_ip_source'    => 'remote', // remote | cf | xff.
			'lim_whitelist'    => '',

			// Two-factor login.
			'tfa_enable'       => 0,
			'tfa_roles'        => '',

			// SSL & HTTPS.
			'ssl_redirect'     => 'off', // off | php | htaccess.
			'ssl_mixed'        => 0,
			'ssl_proxy'        => 1,

			// Hardening.
			'h_hide_version'   => 1,
			'h_xmlrpc'         => 1,
			'h_rest_users'     => 1,
			'h_author_scan'    => 1,
			'h_block_files'    => 1,
			'h_no_indexes'     => 0,
			'h_uploads_php'    => 0,
			'h_file_edit'      => 0,
			'h_app_passwords'  => 0,
		);
	}

	public static function all() {
		if ( null === self::$opts ) {
			$saved      = get_option( self::OPT, array() );
			self::$opts = wp_parse_args( is_array( $saved ) ? $saved : array(), self::defaults() );
		}
		return self::$opts;
	}

	public static function opt( $key ) {
		$o = self::all();
		return isset( $o[ $key ] ) ? $o[ $key ] : null;
	}

	public static function save( array $new ) {
		$merged = wp_parse_args( $new, self::all() );
		update_option( self::OPT, $merged, true );
		self::$opts = $merged;
	}

	public static function is_apache_like() {
		$s = isset( $_SERVER['SERVER_SOFTWARE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) ) : '';
		return ( false !== strpos( $s, 'apache' ) || false !== strpos( $s, 'litespeed' ) );
	}
}

require_once FWMSS_DIR . 'includes/class-htaccess.php';
require_once FWMSS_DIR . 'includes/class-headers.php';
require_once FWMSS_DIR . 'includes/class-hardening.php';
require_once FWMSS_DIR . 'includes/class-login-url.php';
require_once FWMSS_DIR . 'includes/class-captcha.php';
require_once FWMSS_DIR . 'includes/class-limiter.php';
require_once FWMSS_DIR . 'includes/class-2fa.php';
require_once FWMSS_DIR . 'includes/class-ssl.php';
require_once FWMSS_DIR . 'includes/class-updates.php';
if ( file_exists( FWMSS_DIR . 'includes/updates-all.php' ) ) {
	require_once FWMSS_DIR . 'includes/updates-all.php'; // Client build only.
}
if ( file_exists( FWMSS_DIR . 'includes/github-updater.php' ) ) {
	require_once FWMSS_DIR . 'includes/github-updater.php'; // Client build only.
}
if ( is_admin() ) {
	require_once FWMSS_DIR . 'includes/class-admin.php';
}

FWMSS_SSL::init();
FWMSS_Updates::init();
FWMSS_Hardening::init();
FWMSS_Headers::init();
FWMSS_Login_URL::init();
FWMSS_Captcha::init();
FWMSS_Limiter::init();
FWMSS_2FA::init();
if ( is_admin() ) {
	FWMSS_Admin::init();
}

register_activation_hook( __FILE__, function () {
	if ( false === get_option( FWMSS::OPT, false ) ) {
		add_option( FWMSS::OPT, FWMSS::defaults(), '', true );
	}
	FWMSS_Htaccess::write();
} );

register_deactivation_hook( __FILE__, function () {
	FWMSS_Htaccess::remove();
} );
