<?php
/**
 * Plugin Name:       FWM Security – Malware Scanner, Login Protection & 2FA
 * Plugin URI:        https://fixwpmalware.com/fwm-security/
 * Description:       Free WordPress security plugin: malware scanner, firewall with country blocking, login protection, two-factor login, reCAPTCHA, security headers, SSL fix and update control. Built by Fix WP Malware.
 * Version:           1.6.4
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Fix WP Malware
 * Author URI:        https://fixwpmalware.com/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       fwm-security-shield
 */

if ( ! defined( 'ABSPATH' ) ) { exit; }

// Another copy of FWM Security is already running (for example the GitHub and the WordPress.org version): do not load twice.
if ( defined( 'FWMSS_VER' ) ) {
	add_action(
		'admin_notices',
		static function () {
			if ( ! current_user_can( 'activate_plugins' ) ) { return; }
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'Two copies of FWM Security are active. Only one is running. Deactivate the other copy, but do not delete it, because deleting it also removes your FWM Security settings.', 'fwm-security-shield' ) . '</p></div>';
		}
	);
	return;
}

define( 'FWMSS_VER', '1.6.4' );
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
			'login_block'      => '404', // 404 | page | home.
			'login_page'       => 0, // Page ID, used with 'page'.

			// reCAPTCHA v2.
			'cap_enable'       => 0,
			'cap_site'         => '',
			'cap_secret'       => '',
			'cap_login'        => 1,
			'cap_lost'         => 1,
			'cap_register'     => 1,
			'cap_forms'        => 0,
			'cap_elementor'    => 0, // Set only by the 1.6.0 upgrade step.
			'cap_comments'     => 0,

			// Firewall.
			'fw_enable'        => 1,
			'fw_rules'         => 1,
			'fw_bots'          => 1,
			'fw_block_ips'     => '',
			'fw_allow_ips'     => '',
			'fw_message'       => 'Access from your location is not allowed.',
			'geo_enable'       => 0,
			'geo_scope'        => 'login', // login | site.
			'geo_mode'         => 'block', // block | allow.
			'geo_countries'    => '',
			'geo_source'       => 'auto', // auto | cloudflare | database.
			'geo_tor'          => 0,
			'geo_unknown'      => 0,
			'geo_bots'         => 1,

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

	/**
	 * Runs once after each update. Compares the stored version, because the activation hook
	 * does not run on automatic updates.
	 */
	public static function upgrade() {
		$from = (string) get_option( 'fwmss_version', '' );
		if ( FWMSS_VER === $from ) { return; }
		$saved = get_option( self::OPT, false );
		if ( is_array( $saved ) && ( '' === $from || version_compare( $from, '1.6.0', '<' ) ) ) {
			// Before 1.6.0 "On contact forms" also covered Elementor Pro. Keep that protection where it was on.
			self::save( array( 'cap_elementor' => empty( $saved['cap_forms'] ) ? 0 : 1 ) );
			// Cached pages do not have the new reCAPTCHA box yet.
			if ( ! empty( $saved['cap_forms'] ) && ! empty( $saved['cap_enable'] ) ) { add_action( 'init', array( __CLASS__, 'purge_caches' ), 99 ); }
		}
		update_option( 'fwmss_version', FWMSS_VER, true );
	}

	/** Clears the page cache of common cache plugins. */
	public static function purge_caches() {
		require_once FWMSS_DIR . 'includes/class-admin.php';
		FWMSS_Admin::purge();
	}

	/**
	 * Cloudflare's published IP ranges (cloudflare.com/ips).
	 *
	 * @return string[]
	 */
	public static function cloudflare_ranges() {
		return array(
			'173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
			'108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
			'162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
			'2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
			'2a06:98c0::/29', '2c0f:f248::/32',
		);
	}

	/**
	 * Is an IP inside a CIDR range (IPv4 or IPv6)?
	 *
	 * @param string $ip   IP address.
	 * @param string $cidr Range like 1.2.3.0/24.
	 * @return bool
	 */
	public static function ip_in( $ip, $cidr ) {
		list( $net, $bits ) = array_pad( explode( '/', $cidr, 2 ), 2, null );
		$a = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- invalid input returns false.
		$b = @inet_pton( $net ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $a || false === $b || strlen( $a ) !== strlen( $b ) ) {
			return false;
		}
		$bits = null === $bits ? strlen( $a ) * 8 : (int) $bits;
		$full = intdiv( $bits, 8 );
		$rest = $bits % 8;
		if ( substr( $a, 0, $full ) !== substr( $b, 0, $full ) ) {
			return false;
		}
		if ( 0 === $rest ) {
			return true;
		}
		$mask = ( 0xFF << ( 8 - $rest ) ) & 0xFF;
		return ( ord( $a[ $full ] ) & $mask ) === ( ord( $b[ $full ] ) & $mask );
	}

	/**
	 * The address that actually connected to this server.
	 *
	 * @return string
	 */
	public static function remote_addr() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : '';
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
	}

	/**
	 * Did this request come through Cloudflare? Only then can Cloudflare headers be trusted.
	 *
	 * @return bool
	 */
	public static function via_cloudflare() {
		$ip = self::remote_addr();
		foreach ( self::cloudflare_ranges() as $r ) {
			if ( self::ip_in( $ip, $r ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Did this request come from a proxy on a private network (load balancer, local reverse proxy)?
	 * Only then can X-Forwarded-* headers be trusted.
	 *
	 * @return bool
	 */
	public static function via_private_proxy() {
		$ip = self::remote_addr();
		return '' !== $ip && ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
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
require_once FWMSS_DIR . 'includes/class-firewall.php';
require_once FWMSS_DIR . 'includes/class-scanner.php';
if ( file_exists( FWMSS_DIR . 'includes/updates-all.php' ) ) {
	require_once FWMSS_DIR . 'includes/updates-all.php'; // Client build only.
}
if ( file_exists( FWMSS_DIR . 'includes/github-updater.php' ) ) {
	require_once FWMSS_DIR . 'includes/github-updater.php'; // Client build only.
}
if ( is_admin() ) {
	require_once FWMSS_DIR . 'includes/class-admin.php';
}

FWMSS::upgrade();
FWMSS_SSL::init();
FWMSS_Updates::init();
FWMSS_Hardening::init();
FWMSS_Headers::init();
FWMSS_Login_URL::init();
FWMSS_Captcha::init();
FWMSS_Limiter::init();
FWMSS_2FA::init();
FWMSS_Firewall::init();
add_action( FWMSS_Scanner::TICK, array( 'FWMSS_Scanner', 'tick' ) );
if ( is_admin() ) {
	FWMSS_Scanner::init();
}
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
	FWMSS_Firewall::deactivate();
	FWMSS_Login_URL::reset_404();
	FWMSS_Scanner::stop();
} );
