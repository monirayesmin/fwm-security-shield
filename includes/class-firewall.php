<?php
/**
 * Firewall: country blocking, bad request rules, bad bot rules and IP lists.
 *
 * Country data: Cloudflare's CF-IPCountry header when the request really comes
 * through Cloudflare, otherwise the free DB-IP IP to Country Lite database
 * (CC BY 4.0, https://db-ip.com), stored as compact files in uploads/fwmss-geo/.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class FWMSS_Firewall {

	const LOG     = 'fwmss_fw_log';
	const CRON    = 'fwmss_geo_update';
	const GATE    = 'fwmss_geo';

	public static function disabled() {
		return defined( 'FWMSS_DISABLE_FIREWALL' ) && FWMSS_DISABLE_FIREWALL;
	}

	public static function init() {
		add_filter( 'cron_schedules', array( __CLASS__, 'schedules' ) ); // phpcs:ignore WordPress.WP.CronInterval.CronSchedulesInterval -- monthly.
		add_action( self::CRON, array( __CLASS__, 'download_geo' ) );
		if ( self::disabled() || ! FWMSS::opt( 'fw_enable' ) ) { return; }
		add_action( 'init', array( __CLASS__, 'check_request' ), 1 );
		add_action( 'login_init', array( __CLASS__, 'check_login' ), 1 );
		if ( FWMSS::opt( 'geo_enable' ) && ! wp_next_scheduled( self::CRON ) ) {
			wp_schedule_event( time() + DAY_IN_SECONDS, 'fwmss_monthly', self::CRON );
		}
	}

	public static function schedules( $s ) {
		$s['fwmss_monthly'] = array( 'interval' => 30 * DAY_IN_SECONDS, 'display' => 'Once a month' );
		return $s;
	}

	/* ---------------------------------------------------------- checks */

	/** This server's own addresses. Requests from the server to itself (WooCommerce, Action Scheduler, loopbacks) are never blocked. */
	public static function server_ips() {
		$ips = array( '127.0.0.1', '::1' );
		foreach ( array( 'SERVER_ADDR', 'LOCAL_ADDR' ) as $k ) {
			if ( ! empty( $_SERVER[ $k ] ) ) {
				$v = sanitize_text_field( wp_unslash( $_SERVER[ $k ] ) );
				if ( false !== filter_var( $v, FILTER_VALIDATE_IP ) ) { $ips[] = $v; }
			}
		}
		return array_values( array_unique( $ips ) );
	}

	private static function is_trusted_user() {
		return is_user_logged_in() && current_user_can( 'manage_options' );
	}

	private static function lists( $key ) {
		return array_filter( array_map( 'trim', explode( "\n", (string) FWMSS::opt( $key ) ) ) );
	}

	private static function ip_listed( $ip, $key ) {
		foreach ( self::lists( $key ) as $entry ) {
			if ( $entry === $ip || FWMSS::ip_in( $ip, $entry ) ) { return true; }
		}
		return false;
	}

	/** Runs on every request (init). Login-page country checks run in check_login(). */
	public static function check_request() {
		if ( 'cli' === PHP_SAPI || ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() ) { return; }
		$ip = FWMSS_Limiter::ip();
		if ( self::ip_listed( $ip, 'fw_allow_ips' ) || self::is_trusted_user() ) { return; }

		if ( self::ip_listed( $ip, 'fw_block_ips' ) ) { self::block( $ip, 'IP block list' ); }

		if ( FWMSS::opt( 'fw_rules' ) ) {
			$why = self::bad_request();
			if ( $why ) { self::block( $ip, $why ); }
		}
		if ( FWMSS::opt( 'fw_bots' ) ) {
			$why = self::bad_bot();
			if ( $why ) { self::block( $ip, $why ); }
		}

		// The server's own requests skip only the country check; attack rules still apply to them.
		if ( FWMSS::opt( 'geo_enable' ) && ! in_array( $ip, self::server_ips(), true ) ) {
			$scope = FWMSS::opt( 'geo_scope' );
			$xmlrpc = defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST;
			if ( 'site' === $scope || $xmlrpc ) {
				if ( 'site' === $scope && ! $xmlrpc && FWMSS::opt( 'geo_bots' ) && self::is_search_bot( $ip ) ) { return; }
				self::check_country( $ip );
				if ( 'site' === $scope ) { self::cache_gate(); }
			}
		}
	}

	public static function check_login() {
		if ( ! FWMSS::opt( 'geo_enable' ) ) { return; }
		$ip = FWMSS_Limiter::ip();
		if ( in_array( $ip, self::server_ips(), true ) || self::ip_listed( $ip, 'fw_allow_ips' ) ) { return; }
		self::check_country( $ip );
	}

	/**
	 * Page caches (LiteSpeed, WP Super Cache, WP Rocket...) send saved pages before this plugin runs.
	 * So a visitor only gets cached pages after passing the country check once: the first request
	 * of a visitor without the pass cookie is never cached, and caches keep a separate copy per cookie.
	 */
	private static function cache_gate() {
		if ( is_admin() || wp_doing_ajax() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || headers_sent() ) { return; }
		header( 'X-LiteSpeed-Vary: cookie=' . self::GATE );
		if ( isset( $_COOKIE[ self::GATE ] ) && '1' === $_COOKIE[ self::GATE ] ) { return; }
		if ( ! defined( 'DONOTCACHEPAGE' ) ) { define( 'DONOTCACHEPAGE', true ); } // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- standard cache-plugin constant.
		header( 'X-LiteSpeed-Cache-Control: no-cache' );
		header( 'Cache-Control: no-store, max-age=0' );
		$path = COOKIEPATH ? COOKIEPATH : '/';
		if ( PHP_VERSION_ID >= 70300 ) {
			setcookie( self::GATE, '1', array( 'expires' => time() + DAY_IN_SECONDS, 'path' => $path, 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Lax' ) );
		} else {
			setcookie( self::GATE, '1', time() + DAY_IN_SECONDS, $path . '; samesite=Lax', '', is_ssl(), true );
		}
	}

	/** Lets WP Super Cache keep a separate copy for visitors who passed the check. */
	public static function sync_cache_cookie( $on ) {
		if ( $on && function_exists( 'wpsc_add_cookie' ) ) { wpsc_add_cookie( self::GATE ); }
		if ( ! $on && function_exists( 'wpsc_delete_cookie' ) ) { wpsc_delete_cookie( self::GATE ); }
	}

	private static function check_country( $ip ) {
		$cc = self::country( $ip );
		if ( self::country_blocked( $cc ) ) {
			self::block( $ip, 'Country ' . ( '' === $cc ? 'unknown' : $cc ), $cc );
		}
	}

	/** True when this country code must be blocked by the current settings. '' = unknown, T1 = Tor. */
	public static function country_blocked( $cc, $list = null, $mode = null ) {
		if ( 'T1' === $cc ) { return (bool) FWMSS::opt( 'geo_tor' ); }
		if ( '' === $cc || 'XX' === $cc ) { return (bool) FWMSS::opt( 'geo_unknown' ); }
		$list = null === $list ? self::countries() : $list;
		$mode = null === $mode ? FWMSS::opt( 'geo_mode' ) : $mode;
		$in   = in_array( $cc, $list, true );
		return 'allow' === $mode ? ! $in : $in;
	}

	public static function countries() {
		return array_filter( explode( ',', (string) FWMSS::opt( 'geo_countries' ) ) );
	}

	private static function bad_request() {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only matched against attack patterns, never output.
		$qs  = isset( $_SERVER['QUERY_STRING'] ) ? (string) wp_unslash( $_SERVER['QUERY_STRING'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- same as above.
		$path = strtolower( rawurldecode( (string) wp_parse_url( $uri, PHP_URL_PATH ) ) );
		$q    = strtolower( rawurldecode( rawurldecode( $qs ) ) );

		if ( preg_match( '#/\.(env|git|svn|htpasswd|DS_Store)(/|$)#i', $path ) ) { return 'Hidden file probe'; }
		if ( preg_match( '#\.(sql|bak|old|swp)(\.gz|\.zip)?$#', $path ) ) { return 'Backup file probe'; }
		if ( '' === $q ) { return ''; }
		$rules = array(
			'SQL injection'     => '#(union(\s|/\*[^*]*\*/)+(all(\s|/\*[^*]*\*/)+)?select|information_schema|benchmark\s*\(|sleep\s*\(\s*\d|concat\s*\([^)]{0,200}0x[0-9a-f]+|\bor\s+1\s*=\s*1\b)#',
			'Script injection'  => '#(<\s*script|javascript\s*:|\bon(error|load|mouseover)\s*=|<\s*iframe|document\.cookie)#',
			'File access'       => '#(\.\./\.\./|/etc/passwd|wp-config\.php|php://|data://text|expect://|\x00)#',
			'Code injection'    => '#(base64_decode\s*\(|\b(eval|assert|system|passthru|shell_exec)\s*\(\s*[\'"$])#',
		);
		foreach ( $rules as $name => $re ) {
			if ( preg_match( $re, $q ) ) { return $name; }
		}
		return '';
	}

	private static function bad_bot() {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? strtolower( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only matched, never output.
		foreach ( array( 'sqlmap', 'nikto', 'wpscan', 'masscan', 'nmap', 'zgrab', 'acunetix', 'nessus', 'havij', 'dirbuster', 'gobuster', 'nuclei', 'wfuzz', 'ffuf', 'jorgee', 'morfeus', 'libwww-perl', 'netsparker', 'openvas', 'w3af', 'zmeu' ) as $bad ) {
			if ( false !== strpos( $ua, $bad ) ) { return 'Bad bot (' . $bad . ')'; }
		}
		return '';
	}

	/** Google, Bing, Yandex, Apple, DuckDuckGo crawlers, verified by reverse and forward DNS. */
	private static function is_search_bot( $ip ) {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? strtolower( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only matched.
		if ( ! preg_match( '#googlebot|google-inspectiontool|bingbot|yandex|applebot|duckduckbot#', $ua ) ) { return false; }
		$key = 'fwmss_bot_' . md5( $ip );
		$c   = get_transient( $key );
		if ( false !== $c ) { return 'y' === $c; }
		$ok   = false;
		$host = gethostbyaddr( $ip );
		if ( $host && $host !== $ip && preg_match( '#\.(googlebot\.com|google\.com|search\.msn\.com|yandex\.(ru|net|com)|applebot\.apple\.com|duckduckgo\.com)$#', $host ) ) {
			if ( false !== strpos( $ip, ':' ) ) {
				$want = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				foreach ( (array) @dns_get_record( $host, DNS_AAAA ) as $rec ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
					if ( ! empty( $rec['ipv6'] ) && @inet_pton( $rec['ipv6'] ) === $want ) { $ok = true; break; } // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				}
			} else {
				$ok = in_array( $ip, (array) gethostbynamel( $host ), true );
			}
		}
		set_transient( $key, $ok ? 'y' : 'n', DAY_IN_SECONDS );
		return $ok;
	}

	/* ---------------------------------------------------------- block + log */

	private static function block( $ip, $why, $cc = null ) {
		self::log( $ip, $why, null === $cc ? '' : $cc );
		if ( ! headers_sent() ) {
			status_header( 403 );
			nocache_headers();
			header( 'Content-Type: text/html; charset=utf-8' );
		}
		$msg = trim( (string) FWMSS::opt( 'fw_message' ) );
		if ( '' === $msg ) { $msg = 'Access denied.'; }
		echo '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Access denied</title></head>';
		echo '<body style="margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:#f4f7fb;color:#1d2327"><div style="text-align:center;padding:40px 24px"><div style="font-size:46px">&#128683;</div><div style="font-size:22px;font-weight:700;margin:10px 0 6px">Access denied</div><div style="color:#50575e">' . esc_html( $msg ) . '</div>';
		// @client-only-start
		echo '<div style="color:#a7aaad;font-size:12px;margin-top:18px">Protected by FWM Security</div>';
		// @client-only-end
		echo '</div></body></html>';
		exit;
	}

	private static function log( $ip, $why, $cc ) {
		$log = get_option( self::LOG, array() );
		if ( ! is_array( $log ) ) { $log = array(); }
		if ( $log && ( (int) $log[0]['t'] >= time() || ( $log[0]['ip'] === $ip && $log[0]['r'] === $why && time() - (int) $log[0]['t'] < 60 ) ) ) { return; }
		if ( '' === $cc && FWMSS::opt( 'geo_enable' ) ) { $cc = self::country( $ip ); }
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ), 0, 120 ) : '';
		array_unshift( $log, array( 't' => time(), 'ip' => $ip, 'c' => $cc, 'r' => $why, 'u' => $uri ) );
		update_option( self::LOG, array_slice( $log, 0, 300 ), false );
	}

	/* ---------------------------------------------------------- country lookup */

	public static function source() {
		$s = FWMSS::opt( 'geo_source' );
		if ( 'cloudflare' === $s || 'database' === $s ) { return $s; }
		return ( FWMSS::via_cloudflare() && ! empty( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ) ? 'cloudflare' : 'database';
	}

	/** Two-letter code, T1 for Tor (Cloudflare only), or '' when unknown. */
	public static function country( $ip ) {
		static $cache = array();
		if ( isset( $cache[ $ip ] ) ) { return $cache[ $ip ]; }
		$cc = '';
		if ( 'cloudflare' === self::source() && FWMSS::via_cloudflare() && FWMSS_Limiter::ip() === $ip && ! empty( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ) {
			$cc = strtoupper( substr( preg_replace( '/[^A-Za-z0-9]/', '', sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ) ), 0, 2 ) );
			if ( 'XX' === $cc ) { $cc = ''; }
		}
		if ( '' === $cc ) { $cc = self::db_lookup( $ip ); }
		$cache[ $ip ] = $cc;
		return $cc;
	}

	public static function geo_dir() {
		$u = wp_upload_dir( null, false );
		return trailingslashit( $u['basedir'] ) . 'fwmss-geo/';
	}

	private static function db_lookup( $ip ) {
		$packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- invalid input returns false.
		if ( false === $packed ) { return ''; }
		$v4   = 4 === strlen( $packed );
		$size = $v4 ? 4 : 8;
		$key  = substr( $packed, 0, $size );
		$file = self::geo_dir() . ( $v4 ? 'v4.bin' : 'v6.bin' );
		if ( ! is_readable( $file ) ) { return ''; }
		$fh = fopen( $file, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- binary search needs fseek.
		if ( ! $fh ) { return ''; }
		$head = fread( $fh, 8 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
		if ( strlen( $head ) < 8 || substr( $head, 0, 4 ) !== ( $v4 ? 'FWG4' : 'FWG6' ) ) { fclose( $fh ); return ''; } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		$n   = unpack( 'N', substr( $head, 4, 4 ) )[1];
		$rec = $size * 2 + 2;
		$lo  = 0;
		$hi  = $n - 1;
		$cc  = '';
		while ( $lo <= $hi ) {
			$mid = ( $lo + $hi ) >> 1;
			fseek( $fh, 8 + $mid * $rec );
			$r = fread( $fh, $rec ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
			if ( strlen( $r ) !== $rec ) { break; }
			$start = substr( $r, 0, $size );
			$end   = substr( $r, $size, $size );
			if ( strcmp( $key, $start ) < 0 ) { $hi = $mid - 1; }
			elseif ( strcmp( $key, $end ) > 0 ) { $lo = $mid + 1; }
			else { $cc = substr( $r, $size * 2, 2 ); break; }
		}
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		return preg_match( '/^[A-Z]{2}$/', $cc ) ? $cc : '';
	}

	public static function geo_status() {
		$d = self::geo_dir();
		$ok = is_readable( $d . 'v4.bin' ) && is_readable( $d . 'v6.bin' );
		return array( 'installed' => $ok, 'updated' => (int) get_option( 'fwmss_geo_updated', 0 ) );
	}

	/** Puts the country database in the uploads folder. Returns true or an error message. */
	public static function download_geo() {
		// @client-only-start
		if ( ! function_exists( 'download_url' ) ) { require_once ABSPATH . 'wp-admin/includes/file.php'; }
		// @client-only-end
		$dir = self::geo_dir();
		if ( ! wp_mkdir_p( $dir ) ) { return 'Could not create ' . $dir; }
		if ( ! file_exists( $dir . 'index.php' ) ) { file_put_contents( $dir . 'index.php', "<?php\n// Silence.\n" ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		if ( ! file_exists( $dir . '.htaccess' ) ) { file_put_contents( $dir . '.htaccess', "Require all denied\nDeny from all\n" ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		foreach ( array( 'v4' => 'FWG4', 'v6' => 'FWG6' ) as $v => $magic ) {
			$local = FWMSS_DIR . 'geo/dbip-' . $v . '.dat';
			if ( is_readable( $local ) ) {
				$bin = file_get_contents( $local ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
			// @client-only-start
			} elseif ( defined( 'FWMSS_GEO_URL' ) ) {
				$tmp = download_url( FWMSS_GEO_URL . 'dbip-' . $v . '.bin.gz', 120 );
				if ( is_wp_error( $tmp ) ) { return 'Download failed: ' . $tmp->get_error_message(); }
				$raw = file_get_contents( $tmp ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
				wp_delete_file( $tmp );
				$bin = $raw ? @gzdecode( $raw ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- bad data returns false.
			// @client-only-end
			} else {
				return 'The country database is missing. Please reinstall the plugin.';
			}
			$rec = 'v4' === $v ? 10 : 18;
			if ( ! $bin || substr( $bin, 0, 4 ) !== $magic ) { return 'The downloaded ' . $v . ' file is not valid.'; }
			$n = unpack( 'N', substr( $bin, 4, 4 ) )[1];
			if ( $n < 1000 || strlen( $bin ) !== 8 + $n * $rec ) { return 'The downloaded ' . $v . ' file is incomplete.'; }
			if ( false === file_put_contents( $dir . $v . '.bin.tmp', $bin ) ) { return 'Could not write to ' . $dir; } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			rename( $dir . $v . '.bin.tmp', $dir . $v . '.bin' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
		}
		update_option( 'fwmss_geo_updated', time(), false );
		return true;
	}

	public static function deactivate() {
		wp_clear_scheduled_hook( self::CRON );
	}
}
