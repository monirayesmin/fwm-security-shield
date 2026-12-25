<?php
/**
 * Custom login URL: hides wp-login.php and /wp-admin from visitors who are not logged in.
 *
 * Emergency off switch: add  define( 'FWMSS_DISABLE_LOGIN_URL', true );  to wp-config.php,
 * or rename the plugin folder by FTP.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class FWMSS_Login_URL {
	private static $is_old_login = false;

	public static function active() {
		if ( defined( 'FWMSS_DISABLE_LOGIN_URL' ) && FWMSS_DISABLE_LOGIN_URL ) { return false; }
		if ( is_multisite() ) { return false; }
		return FWMSS::opt( 'login_url_enable' ) && '' !== self::slug();
	}

	public static function slug() {
		return sanitize_title( (string) FWMSS::opt( 'login_slug' ) );
	}

	public static function reserved() {
		return array( 'wp-admin', 'admin', 'login', 'wp-login', 'wp-login-php', 'dashboard', 'wp-content', 'wp-includes', 'wp-json', 'feed', 'xmlrpc', 'wp-register', 'wp-signup', 'wp-activate', 'my-account' );
	}

	public static function init() {
		if ( ! self::active() ) { return; }
		add_action( 'plugins_loaded', array( __CLASS__, 'detect' ), 1 );
		add_action( 'wp_loaded', array( __CLASS__, 'route' ) );
		add_filter( 'site_url', array( __CLASS__, 'filter_site_url' ), 10, 4 );
		add_filter( 'network_site_url', array( __CLASS__, 'filter_network_site_url' ), 10, 3 );
		add_filter( 'wp_redirect', array( __CLASS__, 'filter_redirect' ), 10, 2 );
		add_filter( 'site_option_welcome_email', array( __CLASS__, 'filter_welcome_email' ) );
		add_filter( 'user_request_action_email_content', array( __CLASS__, 'filter_welcome_email' ) );
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
	}

	/** The new login URL. */
	public static function url( $scheme = null ) {
		$slug = self::slug();
		$ps = (string) get_option( 'permalink_structure' );
		if ( '' !== $ps ) {
			return home_url( '/', $scheme ) . $slug . ( '/' === substr( $ps, -1 ) ? '/' : '' );
		}
		return home_url( '/', $scheme ) . '?' . $slug;
	}

	private static function request_path() {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? rawurldecode( esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) : '';
		$path = wp_parse_url( $uri, PHP_URL_PATH );
		return array( $uri, untrailingslashit( (string) $path ) );
	}

	private static function rel( $url ) {
		return untrailingslashit( (string) wp_parse_url( $url, PHP_URL_PATH ) );
	}

	public static function detect() {
		global $pagenow;
		list( $uri, $path ) = self::request_path();
		$slug               = self::slug();

		$is_new = ( $path === self::rel( home_url( $slug ) ) )
			|| ( ! get_option( 'permalink_structure' ) && isset( $_GET[ $slug ] ) && '' === $_GET[ $slug ] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- login page routing, WordPress itself checks this request.

		$is_old = ! is_admin() && (
			false !== stripos( $uri, 'wp-login.php' )
			|| $path === self::rel( site_url( 'wp-login' ) )
			|| false !== stripos( $uri, 'wp-register.php' )
			|| $path === self::rel( site_url( 'wp-register' ) )
		);

		if ( $is_new ) {
			$_SERVER['SCRIPT_NAME'] = '/' . $slug;
			$pagenow                = 'wp-login.php'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride
		} elseif ( $is_old ) {
			self::$is_old_login    = true;
			$_SERVER['REQUEST_URI'] = '/' . str_repeat( '-/', 10 );
			$pagenow                = 'index.php'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride
		}
	}

	public static function route() {
		global $pagenow;
		list( , $path ) = self::request_path();

		// Password-protected post form posts to wp-login.php?action=postpass: let it through.
		// Check $_REQUEST, which is what wp-login.php reads: a POSTed "action" overrides the URL one.
		if ( isset( $_GET['action'], $_REQUEST['action'] ) && 'postpass' === $_GET['action'] && 'postpass' === $_REQUEST['action'] && isset( $_POST['post_password'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- login page routing, WordPress itself checks this request.
			return;
		}

		if ( is_admin() && ! is_user_logged_in() && ! defined( 'WP_CLI' ) && ! wp_doing_ajax() && ! wp_doing_cron()
			&& 'admin-post.php' !== $pagenow && $path !== self::rel( admin_url( 'options.php' ) ) ) {
			self::block();
		}

		$raw_path = (string) wp_parse_url( isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '', PHP_URL_PATH );
		if ( 'wp-login.php' === $pagenow && 'GET' === ( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET' )
			&& '/' === substr( (string) get_option( 'permalink_structure' ), -1 ) && '/' !== substr( $raw_path, -1 ) ) {
			$qs = isset( $_SERVER['QUERY_STRING'] ) && '' !== $_SERVER['QUERY_STRING'] ? '?' . wp_unslash( $_SERVER['QUERY_STRING'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- kept as-is for the redirect, which runs through wp_safe_redirect().
			wp_safe_redirect( self::url() . $qs );
			exit;
		}

		if ( self::$is_old_login ) {
			self::block();
		}

		if ( 'wp-login.php' === $pagenow ) {
			global $error, $interim_login, $action, $user_login, $user, $redirect_to;
			if ( is_user_logged_in() && ! isset( $_REQUEST['action'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- login page routing, WordPress itself checks this request.
				wp_safe_redirect( admin_url() );
				exit;
			}
			require_once ABSPATH . 'wp-login.php';
			exit;
		}
	}

	/** What a blocked visitor sees. */
	private static function block() {
		if ( 'home' === FWMSS::opt( 'login_block' ) ) {
			wp_safe_redirect( home_url( '/' ) );
			exit;
		}
		if ( is_admin() ) {
			// Never render theme templates inside the admin context: send to a URL that 404s.
			wp_safe_redirect( home_url( '/fwmss-page-not-found/' ) );
			exit;
		}
		global $pagenow, $wp_query;
		$pagenow                = 'index.php'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride
		$_SERVER['REQUEST_URI'] = '/' . str_repeat( '-/', 10 );
		if ( ! defined( 'WP_USE_THEMES' ) ) {
			define( 'WP_USE_THEMES', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- WordPress core constant, needed to load the theme's 404 page.
		}
		nocache_headers();
		wp();
		if ( isset( $wp_query ) ) { $wp_query->set_404(); }
		status_header( 404 );
		require_once ABSPATH . WPINC . '/template-loader.php';
		exit;
	}

	private static function swap( $url, $scheme = null ) {
		if ( false !== strpos( $url, 'wp-login.php?action=postpass' ) ) { return $url; }
		if ( false === strpos( $url, 'wp-login.php' ) ) { return $url; }
		if ( is_ssl() ) { $scheme = 'https'; }
		$parts = explode( '?', $url, 2 );
		if ( isset( $parts[1] ) ) {
			parse_str( $parts[1], $args );
			if ( isset( $args['login'] ) ) { $args['login'] = rawurlencode( $args['login'] ); }
			return add_query_arg( $args, self::url( $scheme ) );
		}
		return self::url( $scheme );
	}

	public static function filter_site_url( $url, $path, $scheme, $blog_id ) {
		return self::swap( $url, $scheme );
	}

	public static function filter_network_site_url( $url, $path, $scheme ) {
		return self::swap( $url, $scheme );
	}

	public static function filter_redirect( $location, $status ) {
		global $pagenow;
		// A logged-out visitor sent to the login page from anywhere else (options.php,
		// customize.php, wp-signup.php...) would learn the hidden address. Block instead.
		$loc    = (string) $location;
		$to_new = self::rel( $loc ) === self::rel( self::url() ) || ( ! get_option( 'permalink_structure' ) && false !== strpos( $loc, '?' . self::slug() ) );
		if ( ( false !== strpos( $loc, 'wp-login.php' ) || $to_new ) && false === strpos( $loc, 'action=postpass' )
			&& 'wp-login.php' !== $pagenow && ! is_user_logged_in() ) {
			return 'home' === FWMSS::opt( 'login_block' ) ? home_url( '/' ) : home_url( '/fwmss-page-not-found/' );
		}
		return self::swap( $location );
	}

	public static function filter_welcome_email( $value ) {
		return str_replace( 'wp-login.php', trailingslashit( self::slug() ), (string) $value );
	}
}
