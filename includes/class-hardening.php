<?php
/**
 * One-click WordPress hardening.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class FWMSS_Hardening {

	public static function init() {
		$o = FWMSS::all();

		if ( $o['h_xmlrpc'] ) {
			if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
				if ( ! headers_sent() ) { status_header( 403 ); header( 'Content-Type: text/plain; charset=utf-8' ); }
				exit( 'XML-RPC is disabled on this site.' );
			}
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array' );
			add_filter( 'wp_headers', array( __CLASS__, 'drop_pingback_header' ) );
			add_filter( 'pings_open', '__return_false', 9999 );
			add_action( 'init', array( __CLASS__, 'drop_rsd' ) );
		}

		if ( $o['h_hide_version'] ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_filter( 'style_loader_src', array( __CLASS__, 'strip_ver' ), 9999 );
			add_filter( 'script_loader_src', array( __CLASS__, 'strip_ver' ), 9999 );
		}

		if ( $o['h_rest_users'] ) {
			add_filter( 'rest_endpoints', array( __CLASS__, 'rest_users' ) );
			// Usernames also show in the users sitemap and in oEmbed data.
			add_filter( 'wp_sitemaps_add_provider', array( __CLASS__, 'no_user_sitemap' ), 10, 2 );
			add_filter( 'oembed_response_data', array( __CLASS__, 'oembed_no_author' ) );
		}

		if ( $o['h_author_scan'] ) {
			add_action( 'template_redirect', array( __CLASS__, 'author_scan' ), 1 );
			add_filter( 'redirect_canonical', array( __CLASS__, 'no_author_canonical' ), 10, 2 );
		}

		if ( $o['h_file_edit'] ) {
			add_filter( 'map_meta_cap', array( __CLASS__, 'no_file_edit' ), 10, 2 );
		}

		if ( $o['h_app_passwords'] ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}
	}

	public static function drop_rsd() {
		remove_action( 'wp_head', 'rsd_link' );
	}

	public static function drop_pingback_header( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/** Remove ?ver= only when it equals the WordPress version (keeps plugin cache busting). */
	public static function strip_ver( $src ) {
		if ( ! is_string( $src ) || false === strpos( $src, 'ver=' ) ) { return $src; }
		$wp = get_bloginfo( 'version' );
		$q  = wp_parse_url( $src, PHP_URL_QUERY );
		if ( $q ) {
			parse_str( $q, $args );
			if ( isset( $args['ver'] ) && $args['ver'] === $wp ) { $src = remove_query_arg( 'ver', $src ); }
		}
		return $src;
	}

	public static function rest_users( $endpoints ) {
		if ( is_user_logged_in() ) { return $endpoints; }
		foreach ( array_keys( $endpoints ) as $route ) {
			if ( 0 === strpos( $route, '/wp/v2/users' ) ) { unset( $endpoints[ $route ] ); }
		}
		return $endpoints;
	}

	/**
	 * Remove the users sitemap (it lists author URLs that contain usernames).
	 *
	 * @param WP_Sitemaps_Provider|false $provider Provider.
	 * @param string                     $name     Provider name.
	 * @return WP_Sitemaps_Provider|false
	 */
	public static function no_user_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Remove the author name and URL from oEmbed data.
	 *
	 * @param array $data oEmbed data.
	 * @return array
	 */
	public static function oembed_no_author( $data ) {
		unset( $data['author_name'], $data['author_url'] );
		return $data;
	}

	public static function author_scan() {
		if ( is_user_logged_in() || is_admin() ) { return; }
		if ( isset( $_GET['author'] ) && '' !== $_GET['author'] ) { // phpcs:ignore WordPress.Security.NonceVerification
			nocache_headers();
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	public static function no_author_canonical( $redirect, $requested ) {
		if ( ! is_user_logged_in() && preg_match( '/[?&]author=\d+/i', (string) $requested ) ) { return false; }
		return $redirect;
	}

	public static function no_file_edit( $caps, $cap ) {
		if ( in_array( $cap, array( 'edit_themes', 'edit_plugins', 'edit_files' ), true ) ) {
			$caps[] = 'do_not_allow';
		}
		return $caps;
	}
}
