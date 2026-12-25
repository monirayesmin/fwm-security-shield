<?php
/**
 * HTTP security headers.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class FWMSS_Headers {

	public static function init() {
		add_action( 'send_headers', array( __CLASS__, 'emit' ) );
		add_action( 'login_init', array( __CLASS__, 'emit' ) );
		add_action( 'admin_init', array( __CLASS__, 'emit_admin' ), 1 );
	}

	/** Header name => value, based on the settings. */
	public static function header_list() {
		$o = FWMSS::all();
		$h = array();
		if ( $o['hdr_hsts'] ) {
			$v = 'max-age=' . max( 0, (int) $o['hdr_hsts_age'] );
			if ( $o['hdr_hsts_sub'] ) { $v .= '; includeSubDomains'; }
			$h['Strict-Transport-Security'] = $v;
		}
		if ( $o['hdr_csp'] && '' !== trim( (string) $o['hdr_csp_value'] ) ) {
			$csp = trim( preg_replace( '/[\r\n]+/', ' ', (string) $o['hdr_csp_value'] ) );
			// upgrade-insecure-requests breaks every file on a site without SSL.
			if ( 0 !== strpos( home_url(), 'https://' ) ) {
				$csp = trim( preg_replace( '/\s*upgrade-insecure-requests\s*;?/i', ' ', $csp ), " ;\t" );
			}
			if ( '' !== $csp ) { $h['Content-Security-Policy'] = $csp; }
		}
		if ( $o['hdr_xfo'] ) { $h['X-Frame-Options'] = 'SAMEORIGIN'; }
		if ( $o['hdr_nosniff'] ) { $h['X-Content-Type-Options'] = 'nosniff'; }
		if ( $o['hdr_referrer'] ) { $h['Referrer-Policy'] = 'strict-origin-when-cross-origin'; }
		if ( $o['hdr_permissions'] ) { $h['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'; }
		return $h;
	}

	public static function emit_admin() {
		if ( wp_doing_ajax() ) { return; }
		self::emit();
	}

	public static function emit() {
		if ( headers_sent() ) { return; }
		if ( FWMSS::opt( 'hdr_poweredby' ) && function_exists( 'header_remove' ) ) { header_remove( 'X-Powered-By' ); }
		if ( ! FWMSS::opt( 'hdr_enable' ) ) { return; }
		if ( FWMSS_Htaccess::headers_via_htaccess() ) { return; } // Already set by the server.
		foreach ( self::header_list() as $name => $value ) {
			if ( 'Strict-Transport-Security' === $name && ! is_ssl() ) { continue; }
			header( $name . ': ' . $value );
		}
	}
}
