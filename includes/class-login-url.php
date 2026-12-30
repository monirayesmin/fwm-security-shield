<?php
/**
 * Custom login URL: hides wp-login.php and /wp-admin from visitors who are not logged in.
 *
 * Emergency off switch: add  define( 'FWMSS_DISABLE_LOGIN_URL', true );  to wp-config.php,
 * or rename the plugin folder by FTP.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class FWMSS_Login_URL {
	const PAGE_404 = 'fwmss_404_page';
	const CRON_404 = 'fwmss_404_refresh';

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
		add_action( self::CRON_404, array( __CLASS__, 'refresh_404' ) );
		add_action( 'switch_theme', array( __CLASS__, 'reset_404' ) );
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
			self::go( self::url() . $qs );
		}

		if ( self::$is_old_login ) {
			self::block();
		}

		if ( 'wp-login.php' === $pagenow ) {
			global $error, $interim_login, $action, $user_login, $user, $redirect_to;
			if ( is_user_logged_in() && ! isset( $_REQUEST['action'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- login page routing, WordPress itself checks this request.
				self::go( admin_url() );
			}
			require_once ABSPATH . 'wp-login.php';
			exit;
		}
	}

	/** What a blocked visitor sees. */
	private static function block() {
		$to = self::destination();
		if ( '' !== $to ) { self::go( $to ); }
		// The saved copy is the full page. Page builders such as Elementor do not load their 404 page on wp-login.php.
		self::show_404();
		if ( is_admin() ) {
			// Never render theme templates inside the admin context.
			self::go( self::plain_404() );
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

	/**
	 * Redirect that browsers and caches must not remember. Some servers add "keep for 2 hours" to every answer,
	 * and then people still see the blocked page after they log in.
	 */
	private static function go( $url ) {
		nocache_headers();
		wp_safe_redirect( $url );
		exit;
	}

	/** Where blocked visitors go: the home page, the chosen page, or '' for the 404 page. */
	private static function destination() {
		$mode = FWMSS::opt( 'login_block' );
		if ( 'home' === $mode ) { return home_url( '/' ); }
		if ( 'page' !== $mode ) { return ''; }
		$id = (int) FWMSS::opt( 'login_page' );
		if ( $id < 1 || 'page' !== get_post_type( $id ) || 'publish' !== get_post_status( $id ) ) { return ''; }
		$url = (string) wp_validate_redirect( (string) get_permalink( $id ), '' );
		return self::rel( $url ) === self::rel( self::url() ) ? '' : $url;
	}

	/** An address that does not exist, so the site shows its own 404 page there. */
	private static function plain_404() {
		return home_url( '/page-not-found/' );
	}

	private static function sign( $kind, $body ) {
		return wp_hash( 'fwmss404|' . $kind . '|' . $body, 'auth' );
	}

	/** The saved 404 page, or null when there is none or somebody else changed it. */
	private static function saved_404() {
		$c = get_option( self::PAGE_404 );
		if ( ! is_array( $c ) || ! isset( $c['t'], $c['k'], $c['b'], $c['h'] ) || ! is_string( $c['b'] ) || ! is_string( $c['h'] ) ) { return null; }
		return hash_equals( self::sign( (string) $c['k'], $c['b'] ), $c['h'] ) ? $c : null;
	}

	/** Show the site's own 404 page at the address the visitor typed. Returns when no fresh copy is saved yet. */
	private static function show_404() {
		$c   = self::saved_404();
		$age = null === $c ? DAY_IN_SECONDS : time() - (int) $c['t'];
		if ( $age >= HOUR_IN_SECONDS ) { self::queue_404(); }
		if ( null === $c || $age >= DAY_IN_SECONDS || 'none' === $c['k'] ) { return; }
		if ( 'url' === $c['k'] ) { self::go( $c['b'] ); }
		if ( ! defined( 'DONOTCACHEPAGE' ) ) { define( 'DONOTCACHEPAGE', true ); } // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- shared by cache plugins.
		status_header( 404 );
		nocache_headers();
		header( 'Content-Type: text/html; charset=' . get_option( 'blog_charset' ) );
		echo $c['b']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- the site's own public 404 page, signed when it was saved.
		exit;
	}

	/** Get a new copy of the 404 page in the background. */
	public static function queue_404() {
		if ( ! wp_next_scheduled( self::CRON_404 ) ) { wp_schedule_single_event( time(), self::CRON_404 ); }
	}

	public static function reset_404() {
		delete_option( self::PAGE_404 );
		wp_clear_scheduled_hook( self::CRON_404 );
	}

	/** Runs in the background: open an address that does not exist, as a visitor, and keep what the site shows there. */
	public static function refresh_404() {
		if ( ! self::active() ) { return; }
		$max  = 2 * MB_IN_BYTES;
		$slug = 'page-not-found-' . strtolower( wp_generate_password( 10, false ) );
		$r    = wp_remote_get( home_url( '/' . $slug . '/' ), array( 'timeout' => 20, 'redirection' => 0, 'limit_response_size' => $max, 'headers' => array( 'Accept' => 'text/html' ) ) );
		$code = (int) wp_remote_retrieve_response_code( $r );
		$kind = 'none';
		$body = '';
		if ( in_array( $code, array( 404, 410 ), true ) ) {
			$html = (string) wp_remote_retrieve_body( $r );
			$type = wp_remote_retrieve_header( $r, 'content-type' );
			if ( is_string( $type ) && 0 === stripos( $type, 'text/html' ) && strlen( $html ) < $max && false !== stripos( $html, '</html>' ) ) {
				$kind = 'html';
				$body = str_replace( $slug, 'page-not-found', $html );
			}
		} elseif ( in_array( $code, array( 301, 302, 303, 307, 308 ), true ) ) {
			// Some sites send every missing address to one page.
			$to = wp_remote_retrieve_header( $r, 'location' );
			$to = is_string( $to ) ? wp_validate_redirect( wp_sanitize_redirect( $to ), '' ) : '';
			if ( preg_match( '#^https?://#i', $to ) && ! preg_match( '#wp-login|wp-admin|' . preg_quote( $slug, '#' ) . '#i', $to ) && self::rel( $to ) !== self::rel( self::url() ) ) {
				$kind = 'url';
				$body = $to;
			}
		}
		update_option( self::PAGE_404, array( 't' => time(), 'k' => $kind, 'b' => $body, 'h' => self::sign( $kind, $body ) ), false );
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
			if ( ! headers_sent() ) { nocache_headers(); }
			$to = self::destination();
			return '' !== $to ? $to : self::plain_404();
		}
		return self::swap( $location );
	}

	public static function filter_welcome_email( $value ) {
		return str_replace( 'wp-login.php', trailingslashit( self::slug() ), (string) $value );
	}
}
