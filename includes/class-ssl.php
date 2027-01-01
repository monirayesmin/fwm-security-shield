<?php
/**
 * SSL & HTTPS: one-click fix, HTTPS redirect, mixed content fixer and database URL replace.
 *
 * @package FWM_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * SSL tools.
 */
class FWMSS_SSL {

	const BATCH = 200;

	/**
	 * Hooks.
	 */
	public static function init() {
		self::proxy_fix();
		if ( 'off' !== self::redirect_mode() ) {
			// PHP redirect. In .htaccess mode it is only a fallback in case the server ignores .htaccess.
			add_action( 'init', array( __CLASS__, 'redirect' ), 1 );
		}
		if ( FWMSS::opt( 'ssl_mixed' ) ) {
			// WordPress 6.9 and later: the whole page, in the output buffer that WordPress opens and closes itself.
			add_filter( 'wp_template_enhancement_output_buffer', array( __CLASS__, 'fix_html' ), 9999 );
			// The login page and older WordPress versions: the places where links are made.
			foreach ( array( 'the_content', 'the_excerpt', 'widget_text', 'widget_block_content', 'post_thumbnail_html', 'wp_get_attachment_url', 'script_loader_src', 'style_loader_src', 'wp_get_custom_css', 'get_header_image_tag', 'get_custom_logo', 'login_headerurl', 'elementor/frontend/the_content' ) as $hook ) {
				add_filter( $hook, array( __CLASS__, 'fix_html' ), 9999 );
			}
		}
		add_action( 'wp_ajax_fwmss_ssl_check', array( __CLASS__, 'ajax_check' ) );
		add_action( 'wp_ajax_fwmss_sr_plan', array( __CLASS__, 'ajax_plan' ) );
		add_action( 'wp_ajax_fwmss_sr_step', array( __CLASS__, 'ajax_step' ) );
		add_action( 'wp_ajax_fwmss_sr_done', array( __CLASS__, 'ajax_done' ) );
		add_action( 'wp_ajax_fwmss_ssl_finalize', array( __CLASS__, 'ajax_finalize' ) );
	}

	/**
	 * Behind a load balancer, proxy or Cloudflare the server sees plain http.
	 * Tell WordPress the visitor is on https so it does not loop or mix content.
	 */
	public static function proxy_fix() {
		if ( is_ssl() || ! FWMSS::opt( 'ssl_proxy' ) ) {
			return;
		}
		$proto  = isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) ) : '';
		$fssl   = isset( $_SERVER['HTTP_X_FORWARDED_SSL'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_SSL'] ) ) ) : '';
		$cfv    = isset( $_SERVER['HTTP_CF_VISITOR'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_VISITOR'] ) ) ) : '';
		$private = FWMSS::via_private_proxy();
		$is_ssl  = ( $private && ( false !== strpos( $proto, 'https' ) || 'on' === $fssl ) ) || ( false !== strpos( $cfv, 'https' ) && FWMSS::via_cloudflare() );
		if ( $is_ssl ) {
			$_SERVER['HTTPS'] = 'on';
		}
	}

	/**
	 * Redirect method: off, php or htaccess. Old versions stored 1 for "on".
	 *
	 * @return string
	 */
	public static function redirect_mode() {
		$v = FWMSS::opt( 'ssl_redirect' );
		if ( 'php' === $v ) {
			return 'php';
		}
		if ( 'htaccess' === $v || 1 === $v || '1' === $v || true === $v ) {
			return FWMSS::is_apache_like() ? 'htaccess' : 'php';
		}
		return 'off';
	}

	/**
	 * True when the site address starts with https://.
	 *
	 * @return bool
	 */
	public static function site_is_https() {
		return 0 === strpos( (string) get_option( 'home' ), 'https://' ) && 0 === strpos( (string) get_option( 'siteurl' ), 'https://' );
	}

	/**
	 * PHP fallback for the 301 redirect (the .htaccess rule handles it first on Apache/LiteSpeed).
	 */
	public static function redirect() {
		if ( is_ssl() || ! self::site_is_https() || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) || 'cli' === PHP_SAPI ) {
			return;
		}
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
		if ( 0 === strpos( $uri, '/.well-known/' ) ) {
			return;
		}
		$host = wp_parse_url( home_url(), PHP_URL_HOST );
		$port = wp_parse_url( home_url(), PHP_URL_PORT );
		// phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- same host as the site address.
		wp_redirect( 'https://' . $host . ( $port ? ':' . $port : '' ) . ( '' === $uri ? '/' : $uri ), 301, 'FWM Security' );
		exit;
	}

	/**
	 * Hosts that belong to this site (with and without www).
	 *
	 * @return string[]
	 */
	private static function own_hosts() {
		$hosts = array();
		foreach ( array( get_option( 'home' ), get_option( 'siteurl' ) ) as $u ) {
			$h = wp_parse_url( (string) $u, PHP_URL_HOST );
			if ( $h ) {
				$hosts[] = strtolower( $h );
				$hosts[] = 0 === strpos( $h, 'www.' ) ? substr( $h, 4 ) : 'www.' . $h;
			}
		}
		return array_values( array_unique( $hosts ) );
	}

	/**
	 * Mixed content fixer: replace http:// links to this site with https://.
	 *
	 * @param string $html Page, part of a page or a link.
	 * @return string
	 */
	public static function fix_html( $html ) {
		if ( ! is_ssl() || is_admin() || ! is_string( $html ) || '' === $html || false === stripos( $html, 'http' ) ) {
			return $html;
		}
		$from = array();
		$to   = array();
		foreach ( self::own_hosts() as $h ) {
			$from[] = 'http://' . $h;
			$to[]   = 'https://' . $h;
			$from[] = 'http:\/\/' . $h;
			$to[]   = 'https:\/\/' . $h;
			$from[] = 'http%3A%2F%2F' . $h;
			$to[]   = 'https%3A%2F%2F' . $h;
		}
		return str_ireplace( $from, $to, $html );
	}

	/**
	 * Does https:// load with a valid certificate?
	 *
	 * @return array{ok:bool,message:string,url:string}
	 */
	public static function check() {
		$host = wp_parse_url( home_url(), PHP_URL_HOST );
		$path = (string) wp_parse_url( home_url(), PHP_URL_PATH );
		$url  = 'https://' . $host . $path . '/';
		$r    = wp_remote_get(
			$url,
			array(
				'timeout'     => 15,
				'sslverify'   => true,
				'redirection' => 3,
				'headers'     => array( 'Cache-Control' => 'no-cache' ),
			)
		);
		if ( is_wp_error( $r ) ) {
			$msg = $r->get_error_message();
			if ( preg_match( '/certificate|ssl|tls/i', $msg ) ) {
				/* translators: %s: error from the server. */
				return array( 'ok' => false, 'message' => sprintf( __( 'The SSL certificate is not valid yet (%s). Install a free SSL certificate in your hosting panel first, then try again.', 'fwm-security-shield' ), $msg ), 'url' => $url );
			}
			/* translators: %s: error from the server. */
			return array( 'ok' => false, 'message' => sprintf( __( 'Could not open the site over https (%s). Your host may block the site from calling itself. Open the https address in your browser: if it shows a padlock, you can continue anyway.', 'fwm-security-shield' ), $msg ), 'url' => $url );
		}
		$code = (int) wp_remote_retrieve_response_code( $r );
		if ( $code >= 500 ) {
			/* translators: %d: HTTP status code. */
			return array( 'ok' => false, 'message' => sprintf( __( 'The certificate works, but the site answered with error %d over https.', 'fwm-security-shield' ), $code ), 'url' => $url );
		}
		return array( 'ok' => true, 'message' => __( 'The SSL certificate is valid. Your site can use https.', 'fwm-security-shield' ), 'url' => $url );
	}

	/* ------------------------------------------------------------------ AJAX */

	/**
	 * Permission and nonce check for every AJAX call.
	 */
	private static function guard() {
		check_ajax_referer( 'fwmss_ajax', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) || ( is_multisite() && ! is_super_admin() ) ) {
			wp_send_json_error( array( 'message' => __( 'You are not allowed to do this.', 'fwm-security-shield' ) ), 403 );
		}
	}

	/**
	 * Read a URL field from the AJAX request.
	 *
	 * @param string $key Field name.
	 * @return string
	 */
	private static function url_param( $key ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked in guard().
		$v = isset( $_POST[ $key ] ) ? trim( sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) ) : '';
		return untrailingslashit( $v );
	}

	/**
	 * SSL check.
	 */
	public static function ajax_check() {
		self::guard();
		wp_send_json_success( self::check() );
	}

	/**
	 * Is this a plain site address: http(s), host, optional port and folder? Nothing else is accepted. Quotes, brackets,
	 * spaces, ? and # could break out of the HTML attribute or script in which the old address stands.
	 *
	 * @param string $url URL.
	 * @return bool
	 */
	public static function is_plain_url( $url ) {
		return strlen( $url ) <= 500
			&& 1 === preg_match( '#^https?://[\p{L}\p{N}](?:[\p{L}\p{N}_-]|\.(?=[\p{L}\p{N}]))*(?::\d{1,5})?(?:/(?:[\p{L}\p{N}._~-]|%[0-9a-f]{2})+)*$#iuD', $url )
			&& ! preg_match( '/%(?:0[0-9a-f]|1[0-9a-f]|2[0267]|3[ce]|5c|60)/i', $url )
			&& esc_url_raw( $url, array( 'http', 'https' ) ) === $url;
	}

	/**
	 * Validate the old/new URL pair.
	 *
	 * @param string $from Old URL.
	 * @param string $to   New URL.
	 * @return true|string True or an error message.
	 */
	private static function validate_pair( $from, $to ) {
		if ( ! self::is_plain_url( $from ) || ! self::is_plain_url( $to ) ) {
			return __( 'Please enter two site addresses that start with http:// or https://, for example https://example.com or https://example.com/blog. Quotes, spaces and other special characters are not allowed.', 'fwm-security-shield' );
		}
		if ( strtolower( $from ) === strtolower( $to ) ) {
			return __( 'The old and new addresses are the same.', 'fwm-security-shield' );
		}
		// Links to another site also change where scripts load from, so this needs the right to post any HTML.
		if ( strtolower( (string) wp_parse_url( $from, PHP_URL_HOST ) ) !== strtolower( (string) wp_parse_url( $to, PHP_URL_HOST ) ) && ! current_user_can( 'unfiltered_html' ) ) {
			return __( 'This site does not allow your account to post unfiltered HTML, so you can only switch between http and https here.', 'fwm-security-shield' );
		}
		return true;
	}

	/**
	 * Tables, primary keys and text columns to process. Options table goes last.
	 */
	public static function ajax_plan() {
		self::guard();
		$from = self::url_param( 'from' );
		$to   = self::url_param( 'to' );
		$ok   = self::validate_pair( $from, $to );
		if ( true !== $ok ) {
			wp_send_json_error( array( 'message' => $ok ) );
		}
		wp_send_json_success( array( 'tables' => array_keys( self::tables() ) ) );
	}

	/**
	 * Site tables with their primary key and text columns.
	 *
	 * @return array<string,array{pk:string,cols:string[]}>
	 */
	private static function tables() {
		global $wpdb;
		$out = array();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$names = $wpdb->get_col( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $wpdb->prefix ) . '%' ) );
		$skip = array();
		if ( is_multisite() ) {
			// Only this site's own tables: never other sites' tables or the shared network tables.
			$skip = array_values( $wpdb->tables( 'global' ) );
		}
		foreach ( (array) $names as $t ) {
			if ( is_multisite() && ( in_array( $t, $skip, true ) || preg_match( '/^' . preg_quote( $wpdb->prefix, '/' ) . '\d+_/', $t ) ) ) {
				continue;
			}
			if ( ! preg_match( '/^[A-Za-z0-9_$]+$/', $t ) ) {
				continue;
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name comes from SHOW TABLES and is checked above.
			$cols = $wpdb->get_results( "DESCRIBE {$t}", ARRAY_A );
			$pk   = array();
			$text = array();
			foreach ( (array) $cols as $c ) {
				if ( 'PRI' === $c['Key'] ) {
					$pk[] = $c['Field'];
				}
				if ( preg_match( '/char|text|json|blob/i', $c['Type'] ) && preg_match( '/^[A-Za-z0-9_$]+$/', $c['Field'] ) ) {
					$text[] = $c['Field'];
				}
			}
			if ( 1 !== count( $pk ) || ! $text || ! preg_match( '/^[A-Za-z0-9_$]+$/', $pk[0] ) ) {
				continue;
			}
			$out[ $t ] = array( 'pk' => $pk[0], 'cols' => array_values( array_diff( $text, array( $pk[0] ) ) ) );
		}
		// Options last, so the site keeps working until the very end.
		if ( isset( $out[ $wpdb->options ] ) ) {
			$opt = $out[ $wpdb->options ];
			unset( $out[ $wpdb->options ] );
			$out[ $wpdb->options ] = $opt;
		}
		return $out;
	}

	/**
	 * Process one batch of one table.
	 */
	public static function ajax_step() {
		global $wpdb;
		self::guard();
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- checked in guard().
		$table = isset( $_POST['table'] ) ? sanitize_key( wp_unslash( $_POST['table'] ) ) : '';
		$last  = isset( $_POST['last'] ) ? sanitize_text_field( wp_unslash( $_POST['last'] ) ) : '';
		$dry   = ! empty( $_POST['dry'] );
		$guid  = ! empty( $_POST['skip_guid'] );
		// phpcs:enable
		$from = self::url_param( 'from' );
		$to   = self::url_param( 'to' );
		$ok   = self::validate_pair( $from, $to );
		if ( true !== $ok ) {
			wp_send_json_error( array( 'message' => $ok ) );
		}
		$all = self::tables();
		$key = null;
		foreach ( array_keys( $all ) as $t ) {
			if ( strtolower( $t ) === $table ) {
				$key = $t;
				break;
			}
		}
		if ( null === $key ) {
			wp_send_json_success( array( 'done' => true, 'last' => '', 'rows' => 0, 'changes' => 0 ) );
		}
		$pk   = $all[ $key ]['pk'];
		$cols = $all[ $key ]['cols'];
		if ( $guid && $key === $wpdb->posts ) {
			$cols = array_values( array_diff( $cols, array( 'guid' ) ) );
		}
		if ( ! $cols ) {
			wp_send_json_success( array( 'done' => true, 'last' => '', 'rows' => 0, 'changes' => 0 ) );
		}

		list( $search, $replace ) = self::pairs( $from, $to );
		$likes  = array();
		$params = array();
		foreach ( $cols as $c ) {
			foreach ( $search as $s ) {
				$likes[]  = "`{$c}` LIKE %s";
				$params[] = '%' . $wpdb->esc_like( $s ) . '%';
			}
		}
		$where = '(' . implode( ' OR ', $likes ) . ')';
		if ( '' !== $last ) {
			$where   .= " AND `{$pk}` > %s";
			$params[] = $last;
		}
		$select = '`' . $pk . '`, `' . implode( '`, `', $cols ) . '`';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- identifiers come from SHOW COLUMNS and are checked.
		$sql = "SELECT {$select} FROM `{$key}` WHERE {$where} ORDER BY `{$pk}` ASC LIMIT " . (int) self::BATCH;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- identifiers come from DESCRIBE and are checked, values are prepared.
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, $params ), ARRAY_A );

		$changed_rows = 0;
		$changes      = 0;
		$new_last     = $last;
		foreach ( (array) $rows as $row ) {
			$new_last = (string) $row[ $pk ];
			$update   = array();
			foreach ( $cols as $c ) {
				if ( null === $row[ $c ] || '' === $row[ $c ] ) {
					continue;
				}
				$count = 0;
				$val   = self::replace_value( $row[ $c ], $search, $replace, $count );
				if ( $count > 0 && $val !== $row[ $c ] ) {
					$update[ $c ] = $val;
					$changes     += $count;
				}
			}
			if ( $update ) {
				++$changed_rows;
				if ( ! $dry ) {
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery
					$wpdb->update( $key, $update, array( $pk => $row[ $pk ] ) );
				}
			}
		}
		$done = count( (array) $rows ) < self::BATCH;
		wp_send_json_success(
			array(
				'done'    => $done,
				'last'    => $new_last,
				'rows'    => $changed_rows,
				'changes' => $changes,
			)
		);
	}

	/**
	 * Plain and JSON-escaped versions of the old and new URL.
	 *
	 * @param string $from Old URL.
	 * @param string $to   New URL.
	 * @return array{0:string[],1:string[]}
	 */
	private static function pairs( $from, $to ) {
		return array(
			array( $from, str_replace( '/', '\/', $from ), rawurlencode( $from ) ),
			array( $to, str_replace( '/', '\/', $to ), rawurlencode( $to ) ),
		);
	}

	/**
	 * Replace inside a value, keeping serialized data valid.
	 *
	 * @param mixed    $data    Value.
	 * @param string[] $search  Search strings.
	 * @param string[] $replace Replacements.
	 * @param int      $count   Number of replacements (by reference).
	 * @return mixed
	 */
	public static function replace_value( $data, $search, $replace, &$count ) {
		if ( is_string( $data ) && is_serialized( $data ) ) {
			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- only stdClass objects are allowed.
			$u = @unserialize( $data, array( 'allowed_classes' => array( 'stdClass' ) ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			if ( false === $u && 'b:0;' !== $data ) {
				return $data; // Broken serialized data: leave it alone.
			}
			if ( self::has_incomplete_object( $u ) ) {
				return $data; // Contains objects we cannot safely edit.
			}
			$before = $count;
			$u      = self::replace_value( $u, $search, $replace, $count );
			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
			return $count > $before ? serialize( $u ) : $data;
		}
		if ( is_array( $data ) ) {
			foreach ( $data as $k => $v ) {
				$data[ $k ] = self::replace_value( $v, $search, $replace, $count );
			}
			return $data;
		}
		if ( is_object( $data ) && ! ( $data instanceof __PHP_Incomplete_Class ) ) {
			foreach ( get_object_vars( $data ) as $k => $v ) {
				$data->$k = self::replace_value( $v, $search, $replace, $count );
			}
			return $data;
		}
		if ( is_string( $data ) ) {
			$n     = 0;
			$data  = str_replace( $search, $replace, $data, $n );
			$count += $n;
		}
		return $data;
	}

	/**
	 * Does a value contain an object of a class we did not load?
	 *
	 * @param mixed $v Value.
	 * @return bool
	 */
	private static function has_incomplete_object( $v ) {
		if ( $v instanceof __PHP_Incomplete_Class ) {
			return true;
		}
		if ( is_array( $v ) || is_object( $v ) ) {
			foreach ( (array) $v as $x ) {
				if ( self::has_incomplete_object( $x ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * After a real replace: clear caches so pages show the new links.
	 */
	public static function ajax_done() {
		self::guard();
		self::clear_caches();
		wp_send_json_success();
	}

	/**
	 * Clear object cache, Elementor CSS and page caches.
	 */
	public static function clear_caches() {
		wp_cache_flush();
		if ( class_exists( '\Elementor\Plugin' ) && isset( \Elementor\Plugin::$instance->files_manager ) ) {
			\Elementor\Plugin::$instance->files_manager->clear_cache();
		}
		FWMSS_Admin::purge();
	}

	/**
	 * Last step of the one-click fix: https site address, redirect and mixed content fixer.
	 */
	public static function ajax_finalize() {
		self::guard();
		$msgs = array();
		$home = (string) get_option( 'home' );
		$site = (string) get_option( 'siteurl' );
		if ( defined( 'WP_HOME' ) && 0 !== strpos( WP_HOME, 'https://' ) ) {
			$msgs[] = __( 'WP_HOME in wp-config.php still uses http://. Change it to https:// there.', 'fwm-security-shield' );
		} elseif ( 0 === strpos( $home, 'http://' ) ) {
			update_option( 'home', 'https://' . substr( $home, 7 ) );
		}
		if ( defined( 'WP_SITEURL' ) && 0 !== strpos( WP_SITEURL, 'https://' ) ) {
			$msgs[] = __( 'WP_SITEURL in wp-config.php still uses http://. Change it to https:// there.', 'fwm-security-shield' );
		} elseif ( 0 === strpos( $site, 'http://' ) ) {
			update_option( 'siteurl', 'https://' . substr( $site, 7 ) );
		}
		FWMSS::save(
			array(
				'ssl_redirect' => ( FWMSS::is_apache_like() && FWMSS_Htaccess::writable( FWMSS_Htaccess::root_file() ) ) ? 'htaccess' : 'php',
				'ssl_mixed'    => 1,
				'ssl_proxy'    => 1,
			)
		);
		$msgs = array_merge( $msgs, FWMSS_Htaccess::write() );
		self::clear_caches();
		wp_send_json_success(
			array(
				'messages' => $msgs,
				'https'    => self::site_is_https(),
				'login'    => wp_login_url( admin_url( 'admin.php?page=fwm-security-shield&tab=ssl' ) ),
				'home'     => home_url( '/' ),
			)
		);
	}
}
