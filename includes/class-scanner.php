<?php
/**
 * Malware scanner. Report only: it reads files and the database and never changes anything.
 *
 * 1. WordPress core files are compared with the official checksums from api.wordpress.org.
 * 2. Plugins from wordpress.org are compared with their official checksums.
 * 3. Everything else (premium plugins, themes, uploads, root) is checked with malware patterns.
 * 4. The database is checked for injected scripts, spam and unknown admins.
 * 5. This plugin's own files are compared with the checksums of its official release.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class FWMSS_Scanner {

	const JOB     = 'fwmss_scan_job';
	const LOCK    = 'fwmss_scan_lock';
	const LAST    = 'fwmss_scan_last';
	const TICK    = 'fwmss_scan_tick';
	const REPORT  = 'fwmss_scan_report';
	const MAX_FINDINGS = 400;
	const IGNORE  = 'fwmss_scan_ignored';
	const CHUNK   = 5000;
	const PAGE    = 200;
	const MAX_SIZE = 3145728; // 3 MB. Larger code files are listed as "not checked".
	const PHP_EXT = array( 'php', 'phtml', 'pht', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'inc' );

	public static function init() {
		add_action( 'wp_ajax_fwmss_scan_start', array( __CLASS__, 'ajax_start' ) );
		add_action( 'wp_ajax_fwmss_scan_step', array( __CLASS__, 'ajax_step' ) );
		add_action( 'wp_ajax_fwmss_scan_stop', array( __CLASS__, 'ajax_stop' ) );
		add_action( 'wp_ajax_fwmss_scan_ignore', array( __CLASS__, 'ajax_ignore' ) );
		add_action( 'wp_ajax_fwmss_scan_view', array( __CLASS__, 'ajax_view' ) );
		add_action( 'admin_post_fwmss_scan_report', array( __CLASS__, 'download' ) );
	}

	/** Who may run scans and see results. */
	public static function allowed() {
		return current_user_can( 'manage_options' ) && ( ! is_multisite() || is_super_admin() );
	}

	private static function guard() {
		check_ajax_referer( 'fwmss_ajax', 'nonce' );
		if ( ! self::allowed() ) {
			wp_send_json_error( array( 'message' => 'Not allowed.' ), 403 );
		}
	}

	private static function dir() {
		$u = wp_upload_dir( null, false );
		$d = trailingslashit( $u['basedir'] ) . 'fwmss-scan/';
		if ( wp_mkdir_p( $d ) ) {
			if ( ! file_exists( $d . 'index.php' ) ) { file_put_contents( $d . 'index.php', "<?php\n// Silence.\n" ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			if ( ! file_exists( $d . '.htaccess' ) ) { file_put_contents( $d . '.htaccess', "Require all denied\nDeny from all\n" ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
		return $d;
	}

	/* ---------------------------------------------------------- folders */

	/** Short name of a file: its path below the WordPress folder, or the full path when it is stored somewhere else. */
	private static function rel( $path ) {
		$path = untrailingslashit( wp_normalize_path( $path ) );
		$root = trailingslashit( wp_normalize_path( ABSPATH ) );
		return 0 === strpos( $path . '/', $root ) ? (string) substr( $path, strlen( $root ) ) : $path;
	}

	/** Full path of a short name made by rel(). */
	private static function abs( $rel ) {
		return preg_match( '#^(/|[A-Za-z]:/)#', $rel ) ? $rel : ABSPATH . $rel;
	}

	/**
	 * Where this site keeps its folders. WordPress lets every one of them be moved or renamed, also out of the WordPress folder.
	 *
	 * @return array<string,string[]> Short names by kind: content, plugins, mu, themes, uploads.
	 */
	private static function places() {
		static $out = null;
		if ( null !== $out ) { return $out; }
		global $wp_theme_directories;
		$up      = wp_upload_dir( null, false );
		$uploads = array( $up['basedir'] );
		if ( is_multisite() && ! is_main_site() ) {
			switch_to_blog( get_main_site_id() ); // The uploads of all sites are below the folder of the main site.
			$up        = wp_upload_dir( null, false );
			$uploads[] = $up['basedir'];
			restore_current_blog();
		}
		$out = array(
			'content' => array( WP_CONTENT_DIR ),
			'plugins' => array( WP_PLUGIN_DIR ),
			'mu'      => array( WPMU_PLUGIN_DIR ),
			'themes'  => array_merge( array( get_theme_root() ), (array) $wp_theme_directories ),
			'uploads' => $uploads,
		);
		foreach ( $out as $kind => $dirs ) { $out[ $kind ] = array_values( array_unique( array_map( array( __CLASS__, 'rel' ), $dirs ) ) ); }
		return $out;
	}

	/** Is this file in one of the site's folders of this kind? */
	private static function is_in( $rel, $kind ) {
		return self::in_dirs( $rel, self::places()[ $kind ] );
	}

	/**
	 * Folders to scan: the WordPress folder, and every content, plugin, theme or uploads folder that is not below it
	 * (moved by a setting, or a link to another disk).
	 *
	 * @return array<string,string> Path => real path.
	 */
	private static function roots() {
		$out = array( untrailingslashit( wp_normalize_path( ABSPATH ) ) => untrailingslashit( wp_normalize_path( (string) realpath( ABSPATH ) ) ) );
		foreach ( self::places() as $dirs ) {
			foreach ( $dirs as $d ) {
				$real = is_dir( self::abs( $d ) ) ? untrailingslashit( wp_normalize_path( (string) realpath( self::abs( $d ) ) ) ) : '';
				if ( '' === $real ) { continue; }
				foreach ( $out as $seen ) { if ( 0 === strpos( $real . '/', $seen . '/' ) ) { continue 2; } }
				$out[ self::abs( $d ) ] = $real;
			}
		}
		return $out;
	}

	/* ---------------------------------------------------------- patterns */

	/** Each: id, name, regex, severity (critical|suspicious), file types. */
	public static function signatures() {
		$sig = array(
			array( 'eval-b64', 'eval() of base64 or compressed code', '#\beval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|gzdecode|strrev)\s*\(#i', 'critical', 'php' ),
			array( 'eval-input', 'Runs code sent by visitors', '#\b(eval|assert|create_function)\s*\(\s*(stripslashes\s*\()?\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)#i', 'critical', 'php' ),
			array( 'exec-input', 'Runs system commands sent by visitors', '#\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)#i', 'critical', 'php' ),
			array( 'preg-e', 'preg_replace with /e code execution', '#preg_replace\s*\(\s*[\'"](.).*\1[a-z]*e[a-z]*[\'"]\s*,#i', 'critical', 'php' ),
			array( 'var-func', 'Function name taken from visitor input', '#\$_(POST|GET|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)#i', 'critical', 'php' ),
			array( 'webshell', 'Known web shell', '#(FilesMan|WSOsetcookie|b374k|c99shell|r57shell|IndoXploit|Mini Shell|Uname:\s*<|Leaf PHPMailer|alfa-?shell|marijuana shell)#i', 'critical', 'php' ),
			array( 'wp-vcd', 'wp-vcd backdoor', '#(wp-vcd|class\.theme-modules\.php|\$tmpcontent\s*=\s*@file_get_contents\(\s*"http)#i', 'critical', 'php' ),
			array( 'hex-chain', 'Heavily obfuscated code', '#(\\\\x[0-9a-f]{2}){40,}#i', 'suspicious', 'php' ),
			array( 'long-b64', 'Very long base64 blob', '#[\'"][A-Za-z0-9+/]{1500,}={0,2}[\'"]#', 'suspicious', 'php' ),
			array( 'goto-obf', 'goto-based obfuscation', '#(goto\s+[a-zA-Z0-9_]+;\s*){8,}#', 'suspicious', 'php' ),
			array( 'upload-sh', 'Hidden file uploader', '#move_uploaded_file\s*\(\s*\$_FILES\s*\[[^\]]+\]\s*\[\s*[\'"]tmp_name[\'"]\s*\]\s*,\s*\$_(POST|GET|REQUEST)#i', 'critical', 'php' ),
			array( 'admin-create', 'Creates hidden admin users', '#wp_create_user\s*\([^;]{0,200};.{0,300}?set_role\s*\(\s*[\'"]administrator#is', 'suspicious', 'php' ),
			array( 'js-fromcc', 'Obfuscated JavaScript loader', '#(eval\s*\(\s*String\.fromCharCode\s*(\.\s*apply|\(\s*[\\\\\'"\w$(\[/+-])|(eval\s*\(\s*atob|document\.write\s*\(\s*unescape)\s*\(\s*[\\\\\'"`\w$(\[/])#i', 'critical', 'php,js,html' ),
			array( 'fake-captcha', 'Fake Cloudflare captcha malware', '#(navigator\.clipboard\.writeText\s*\([^)]*(powershell|mshta|cmd\s*/c)|verify you are human[^<]{0,200}(win\s*\+\s*r|windows\s*\+\s*r))#i', 'critical', 'php,js,html' ),
			array( 'htaccess-redir', 'Spam redirect in .htaccess', '#RewriteCond\s+%\{HTTP_(REFERER|USER_AGENT)\}[^\n]*(google|bing|yahoo|android|iphone)[^\n]*\n[^\n]*RewriteRule[^\n]*https?://#i', 'critical', 'htaccess' ),
			array( 'htaccess-php', '.htaccess makes images run as PHP', '#(AddHandler|AddType|SetHandler)[^\n]*(php|x-httpd)[^\n]*(\.jpg|\.png|\.gif|\.ico|\.txt)#i', 'critical', 'htaccess' ),
		);
		// @client-only-start
		$sig = array_merge( $sig, FWMSS_GitHub_Updater::signatures() );
		// @client-only-end
		return $sig;
	}

	/* ---------------------------------------------------------- checksums */

	/**
	 * Keeps only real file names and real checksums from a downloaded list. Everything else is dropped before it is saved.
	 *
	 * @param mixed  $list   File => checksum, or a list of checksums.
	 * @param int    $len    Length of a checksum: 32 for MD5, 64 for SHA-256.
	 * @param string $prefix Put before every file name.
	 * @return array<string,string[]>
	 */
	private static function clean_sums( $list, $len, $prefix = '' ) {
		$out = array();
		foreach ( is_array( $list ) ? $list : array() as $file => $sums ) {
			$file = wp_check_invalid_utf8( (string) $file );
			if ( '' === $file || 0 !== validate_file( $file ) || preg_match( '/[\x00-\x1f<>"\\\\]/', $file ) ) { continue; }
			$keep = array();
			foreach ( (array) $sums as $h ) {
				if ( is_string( $h ) && strlen( $h ) === $len && ctype_xdigit( $h ) ) { $keep[] = strtolower( $h ); }
			}
			if ( $keep ) { $out[ $prefix . $file ] = $keep; }
		}
		return $out;
	}

	/** Loads a JSON list. Null when that did not work. */
	private static function load_json( $url, $args ) {
		$r = wp_remote_get( $url, $args );
		if ( is_wp_error( $r ) || 200 !== (int) wp_remote_retrieve_response_code( $r ) ) { return null; }
		$j = json_decode( wp_remote_retrieve_body( $r ), true );
		return is_array( $j ) ? $j : null;
	}

	/** Official MD5 sums of the WordPress core files. */
	private static function core_sums() {
		global $wp_version, $wp_local_package;
		$locale = isset( $wp_local_package ) ? $wp_local_package : 'en_US';
		foreach ( array_unique( array( $locale, 'en_US' ) ) as $loc ) {
			$j = self::load_json( 'https://api.wordpress.org/core/checksums/1.0/?' . http_build_query( array( 'version' => $wp_version, 'locale' => $loc ) ), array( 'timeout' => 20 ) );
			if ( empty( $j['checksums'] ) || ! is_array( $j['checksums'] ) ) { continue; }
			$sums = self::clean_sums( isset( $j['checksums'][ $wp_version ] ) ? $j['checksums'][ $wp_version ] : $j['checksums'], 32 );
			if ( $sums ) { return $sums; }
		}
		return array();
	}

	/** Official MD5 sums of wordpress.org plugins, keyed by the short name of the file. */
	private static function plugin_sums() {
		if ( ! function_exists( 'get_plugins' ) ) { require_once ABSPATH . 'wp-admin/includes/plugin.php'; }
		$out = array( 'sums' => array(), 'official' => array(), 'premium' => array() );
		foreach ( get_plugins() as $file => $p ) {
			$slug = dirname( $file );
			if ( '.' === $slug || empty( $p['Version'] ) || basename( FWMSS_DIR ) === $slug ) { continue; }
			$j    = self::load_json( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $p['Version'] ) . '.json', array( 'timeout' => 15 ) );
			$md5  = array();
			foreach ( isset( $j['files'] ) && is_array( $j['files'] ) ? $j['files'] : array() as $f => $h ) { $md5[ $f ] = isset( $h['md5'] ) ? $h['md5'] : array(); }
			$sums = self::clean_sums( $md5, 32, self::rel( WP_PLUGIN_DIR . '/' . $slug ) . '/' );
			if ( ! $sums ) { $out['premium'][] = $slug; continue; }
			$out['official'][] = $slug;
			$out['sums']      += $sums;
		}
		return $out;
	}

	/** SHA-256 sums of this plugin's own release files. Empty when they cannot be loaded. */
	private static function own_sums() {
		$url = 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( basename( FWMSS_DIR ) ) . '/' . rawurlencode( FWMSS_VER ) . '.json';
		// @client-only-start
		$url = sprintf( FWMSS_OWN_URL, rawurlencode( FWMSS_VER ) );
		// @client-only-end
		$j = self::load_json( $url, array( 'timeout' => 15, 'user-agent' => 'FWM-Security/' . FWMSS_VER ) ); // Without the site address.
		if ( ! isset( $j['version'], $j['files'] ) || FWMSS_VER !== $j['version'] || ! is_array( $j['files'] ) ) { return array(); }
		$sha = array();
		foreach ( $j['files'] as $f => $h ) { $sha[ $f ] = is_array( $h ) && isset( $h['sha256'] ) ? $h['sha256'] : $h; }
		return self::clean_sums( $sha, 64 );
	}

	/* ---------------------------------------------------------- start */

	/** Cache, backup and work folders: only code files are checked here. */
	private static function code_only_dirs() {
		$p   = self::places();
		$out = array( 'node_modules', '.git' );
		foreach ( array( 'cache', 'litespeed', 'upgrade', 'ai1wm-backups', 'updraft', 'backups-dup-lite' ) as $d ) { $out[] = $p['content'][0] . '/' . $d; }
		foreach ( $p['uploads'] as $u ) { array_push( $out, $u . '/fwmss-scan', $u . '/fwmss-geo' ); }
		return $out;
	}

	/** The same folders as they appear at the end of a web address. */
	private static function code_only_urls() {
		$up      = wp_upload_dir( null, false );
		$content = basename( (string) wp_parse_url( content_url(), PHP_URL_PATH ) );
		$uploads = basename( (string) wp_parse_url( $up['baseurl'], PHP_URL_PATH ) );
		$out     = array( 'node_modules', '.git', $uploads . '/fwmss-scan', $uploads . '/fwmss-geo' );
		foreach ( array( 'cache', 'litespeed', 'upgrade', 'ai1wm-backups', 'updraft', 'backups-dup-lite' ) as $d ) { $out[] = $content . '/' . $d; }
		return $out;
	}

	private static function in_dirs( $rel, $dirs ) {
		foreach ( $dirs as $s ) { if ( $rel === $s || 0 === strpos( $rel, $s . '/' ) ) { return true; } }
		return false;
	}

	/** Iterator over the files below a folder. Links are not followed. The WordPress folder itself ('') is a root of its own. */
	private static function walk( $root, $skip ) {
		return new RecursiveIteratorIterator(
			new RecursiveCallbackFilterIterator(
				new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ),
				function ( $f ) use ( $skip ) {
					$rel = self::rel( $f->getPathname() );
					return ! $f->isLink() && '' !== $rel && ! self::in_dirs( $rel, $skip );
				}
			),
			RecursiveIteratorIterator::LEAVES_ONLY,
			RecursiveIteratorIterator::CATCH_GET_CHILD
		);
	}

	/** Starts a scan. The work itself is done in steps, on the server, so the page may be closed. */
	public static function ajax_start() {
		self::guard();
		if ( self::job() ) { wp_send_json_success( self::status() ); } // Already running: just show it.
		$dir = self::dir();
		foreach ( array_merge( (array) glob( $dir . '*.txt' ), (array) glob( $dir . '*.json' ) ) as $old ) { if ( $old ) { wp_delete_file( $old ); } }
		delete_option( self::LAST );
		update_option( self::JOB, self::fresh(), false );
		self::kick();
		wp_send_json_success( self::status() );
	}

	private static function fresh() {
		return array( 'started' => time(), 'key' => wp_generate_password( 24, false ), 'phase' => 'prep', 'for' => self::versions(), 'beat' => microtime( true ), 'cron' => 0, 'kick' => time(), 'tries' => 0 );
	}

	/** The checksums of a scan belong to these versions. */
	private static function versions() {
		return FWMSS_VER . '|' . get_bloginfo( 'version' );
	}

	/** Lists the files and loads the official checksums. */
	private static function prepare( $job ) {
		@set_time_limit( 120 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$dir  = self::dir();
		$key  = $job['key'];
		$list = $dir . 'files-' . $key . '.txt';
		$fh   = @fopen( $list, 'wb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( ! $fh ) { $job['error'] = __( 'The scan could not write to the uploads folder. Check its permissions.', 'fwm-security-shield' ); return $job; }
		$n    = 0;
		$skip = self::code_only_dirs();
		$note = array();
		foreach ( array_keys( self::roots() ) as $root ) {
			foreach ( self::walk( $root, $skip ) as $f ) {
				if ( ! $f->isFile() ) { continue; }
				fwrite( $fh, self::rel( $f->getPathname() ) . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
				$n++;
			}
		}
		$t0 = microtime( true );
		foreach ( $skip as $s ) {
			if ( ! is_dir( self::abs( $s ) ) || is_link( self::abs( $s ) ) ) { continue; }
			foreach ( self::walk( self::abs( $s ), array() ) as $f ) {
				if ( microtime( true ) - $t0 > 20 ) { $note[ $s ] = $s; break; } // A page cache can hold a million files.
				if ( ! $f->isFile() || ( ! in_array( strtolower( $f->getExtension() ), self::PHP_EXT, true ) && '.htaccess' !== $f->getFilename() ) ) { continue; }
				fwrite( $fh, self::rel( $f->getPathname() ) . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
				$n++;
			}
		}
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose

		$core = self::core_sums();
		$plug = self::plugin_sums();
		$own  = self::own_sums();
		file_put_contents( $dir . 'sums-' . $key . '.json', wp_json_encode( array( 'core' => $core, 'plugins' => $plug['sums'], 'own' => $own ) ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents

		global $wpdb;
		$tables = $wpdb->get_col( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $wpdb->prefix ) . '%' ) );
		return array_merge( $job, array(
			'phase'    => 'files',
			'total'    => $n,
			'pos'      => 0,
			'offset'   => 0,
			'tables'   => $tables,
			'tpos'     => 0,
			'meta'     => array(),
			'skipped'  => array(),
			'rows'     => 0,
			'core_ok'  => ! empty( $core ),
			'core_n'   => 0,
			'core_bad' => 0,
			'official' => $plug['official'],
			'premium'  => $plug['premium'],
			'findings' => array(),
			'open'     => 0,
			'more'     => 0,
			'own_ok'   => ! empty( $own ),
			'nocheck'  => array(),
			'nocheck_n' => array( 'big' => 0, 'read' => 0, 'hard' => 0 ),
			'partly'   => array_values( $note ),
		) );
	}

	/* ---------------------------------------------------------- step */

	/** The running scan, read straight from the database: another process may have changed or stopped it. */
	private static function job() {
		global $wpdb;
		$v = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::JOB ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$j = is_string( $v ) && is_serialized( $v ) ? @unserialize( trim( $v ), array( 'allowed_classes' => false ) ) : null; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- no objects allowed.
		return is_array( $j ) && isset( $j['beat'], $j['key'], $j['phase'] ) ? $j : null;
	}

	/** Saves the job only when this same scan still exists, so a stopped scan never comes back. */
	private static function save_job( $job ) {
		global $wpdb;
		$job['beat'] = microtime( true );
		$ok = $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value LIKE %s", serialize( $job ), self::JOB, '%' . $wpdb->esc_like( $job['key'] ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
		wp_cache_delete( self::JOB, 'options' );
		return (bool) $ok;
	}

	/** Ends the job. True only for the one process that ended it. */
	private static function drop_job( $job ) {
		global $wpdb;
		$ok = $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value LIKE %s", self::JOB, '%' . $wpdb->esc_like( $job['key'] ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		wp_cache_delete( self::JOB, 'options' );
		return (bool) $ok;
	}

	private static function drop_files( $job ) {
		$dir = self::dir();
		$key = preg_replace( '/[^A-Za-z0-9]/', '', (string) $job['key'] );
		wp_delete_file( $dir . 'files-' . $key . '.txt' );
		wp_delete_file( $dir . 'sums-' . $key . '.json' );
	}

	/** One step at a time, also when several pages and the server work on the same scan. Returns the lock value or ''. */
	private static function lock( $seconds ) {
		global $wpdb;
		$new = ( time() + $seconds ) . '.' . wp_generate_password( 8, false );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery
		if ( $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'off')", self::LOCK, $new ) ) ) { return $new; }
		$old = (string) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::LOCK ) );
		if ( '' === $old || (int) $old > time() ) { return ''; }
		return $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s", $new, self::LOCK, $old ) ) ? $new : '';
		// phpcs:enable WordPress.DB.DirectDatabaseQuery
	}

	public static function unlock( $value ) {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s", self::LOCK, $value ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/** Does one step (about 8 seconds). False when there is nothing to do or another process is busy. */
	private static function run_step( $cron ) {
		$job = self::job();
		if ( ! $job ) { return false; }
		$lock = self::lock( 'prep' === $job['phase'] ? 180 : 60 );
		if ( '' === $lock ) { return false; }
		register_shutdown_function( array( __CLASS__, 'unlock' ), $lock ); // Also after a fatal error.
		$job = self::job(); // Again: it may have moved on before the lock.
		if ( ! $job ) { self::unlock( $lock ); return false; }
		if ( $job['tries'] >= 3 ) {
			self::fail( $job, __( 'The server stopped the same step three times. It may have too little memory or time.', 'fwm-security-shield' ) );
			self::unlock( $lock );
			return false;
		}
		if ( self::versions() !== $job['for'] ) { // Updated during the scan: the official copies changed, so start over.
			self::drop_files( $job );
			$job = array_merge( self::fresh(), array( 'key' => $job['key'], 'started' => $job['started'], 'kick' => $job['kick'] ) );
		}
		$job['tries']++;
		if ( $cron ) { $job['cron'] = time(); }
		if ( ! self::save_job( $job ) ) { self::unlock( $lock ); return false; }
		try {
			if ( 'prep' === $job['phase'] ) {
				$job = self::prepare( $job );
			} elseif ( 'files' === $job['phase'] ) {
				$job = self::step_files( $job, microtime( true ) );
			} elseif ( 'db' === $job['phase'] ) {
				$job = self::step_db( $job, microtime( true ) );
			}
		} catch ( Throwable $e ) {
			self::unlock( $lock );
			return true; // Tried again, at most three times.
		}
		if ( ! empty( $job['error'] ) ) {
			self::fail( $job, $job['error'] );
		} elseif ( 'done' === $job['phase'] ) {
			if ( self::drop_job( $job ) ) {
				self::finish( $job );
				update_option( self::LAST, array( 'state' => 'done', 'seen' => 0 ), false );
			}
		} else {
			$job['tries'] = 0;
			if ( $cron ) { $job['cron'] = time(); }
			if ( ! self::save_job( $job ) && ! self::job() ) { self::drop_files( $job ); } // Stopped meanwhile.
		}
		self::unlock( $lock );
		return true;
	}

	private static function fail( $job, $message ) {
		if ( ! self::drop_job( $job ) ) { return; }
		self::drop_files( $job );
		update_option( self::LAST, array( 'state' => 'failed', 'seen' => 0, 'msg' => $message ), false );
	}

	/** Asks this site's own WP-Cron to go on now, without waiting for the next visitor. */
	public static function kick() {
		wp_clear_scheduled_hook( self::TICK );
		wp_schedule_single_event( time(), self::TICK );
		wp_remote_post( site_url( 'wp-cron.php' ), array( 'timeout' => 0.01, 'blocking' => false, 'sslverify' => apply_filters( 'https_local_ssl_verify', false ) ) ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core filter, used the same way in spawn_cron().
	}

	/** WP-Cron: a few steps, then the next round. */
	public static function tick() {
		if ( ! self::job() ) { return; }
		wp_clear_scheduled_hook( self::TICK );
		wp_schedule_single_event( time() + 90, self::TICK ); // Goes on after a crash too.
		$t0 = microtime( true );
		do {
			if ( ! self::run_step( true ) ) { sleep( 1 ); }
		} while ( self::job() && microtime( true ) - $t0 < 12 );
		if ( self::job() ) {
			add_action( 'shutdown', array( __CLASS__, 'kick' ), 9999 ); // After WordPress released its cron lock.
		} else {
			wp_clear_scheduled_hook( self::TICK );
		}
	}

	/** Stops the scan and removes its work files. The last report stays. */
	public static function stop() {
		$job = self::job();
		if ( $job && self::drop_job( $job ) ) { self::drop_files( $job ); }
		delete_option( self::LOCK );
		wp_clear_scheduled_hook( self::TICK );
		return (bool) $job;
	}

	public static function ajax_stop() {
		self::guard();
		if ( self::stop() ) { update_option( self::LAST, array( 'state' => 'stopped', 'seen' => 1 ), false ); }
		wp_send_json_success( self::status() );
	}

	/** Progress for the screen: "running", or how the last scan ended. */
	public static function status() {
		$job = self::job();
		if ( ! $job ) {
			wp_cache_delete( self::LAST, 'options' );
			$last = get_option( self::LAST );
			return array(
				'state' => is_array( $last ) && isset( $last['state'] ) ? $last['state'] : 'idle',
				'msg'   => is_array( $last ) && isset( $last['msg'] ) ? $last['msg'] : '',
			);
		}
		$prep = 'prep' === $job['phase'];
		$pct  = 0;
		if ( 'files' === $job['phase'] ) { $pct = $job['total'] ? $job['pos'] / $job['total'] * 85 : 85; }
		if ( 'db' === $job['phase'] ) { $pct = 85 + ( count( $job['tables'] ) ? $job['tpos'] / count( $job['tables'] ) * 15 : 15 ); }
		return array(
			'state' => 'running',
			'phase' => $job['phase'],
			'pct'   => round( $pct, 1 ),
			'pos'   => $prep ? 0 : (int) $job['pos'],
			'total' => $prep ? 0 : (int) $job['total'],
			'now'   => isset( $job['now'] ) ? wp_check_invalid_utf8( $job['now'], true ) : '',
		);
	}

	/** The message on the other tabs after a scan ended, until the result was opened. */
	public static function note() {
		$last = get_option( self::LAST );
		if ( ! is_array( $last ) || ! empty( $last['seen'] ) || self::job() ) { return null; }
		if ( 'failed' === $last['state'] ) { return array( 'cls' => 'is-bad', 'text' => __( 'The malware scan could not finish.', 'fwm-security-shield' ) ); }
		$r = self::apply_ignores( get_option( self::REPORT ) );
		if ( 'done' !== $last['state'] || ! is_array( $r ) ) { return null; }
		$n = count( $r['findings'] );
		if ( ! $n ) { return array( 'cls' => 'is-ok', 'text' => __( 'Malware scan finished: your site is clean', 'fwm-security-shield' ) ); }
		if ( ! empty( $r['critical'] ) ) {
			/* translators: %s: number of issues. */
			return array( 'cls' => 'is-bad', 'text' => sprintf( _n( 'Malware scan finished: %s issue found', 'Malware scan finished: %s issues found', $n, 'fwm-security-shield' ), number_format_i18n( $n ) ) );
		}
		/* translators: %s: number of items. */
		return array( 'cls' => 'is-warn', 'text' => sprintf( _n( 'Malware scan finished: %s item to review', 'Malware scan finished: %s items to review', $n, 'fwm-security-shield' ), number_format_i18n( $n ) ) );
	}

	public static function mark_seen() {
		$last = get_option( self::LAST );
		if ( is_array( $last ) && empty( $last['seen'] ) && ! self::job() ) {
			$last['seen'] = 1;
			update_option( self::LAST, $last, false );
		}
	}

	/** The open page asks for progress. When the server cannot go on by itself, the page does the steps, as before. */
	public static function ajax_step() {
		self::guard();
		$job  = self::job();
		$did  = false;
		if ( $job && time() - max( (int) $job['cron'], (int) $job['started'] + ( $job['cron'] ? 0 : -4 ) ) > 8 ) {
			if ( time() - (int) $job['kick'] > 30 ) {
				$job['kick'] = time();
				$lock = self::lock( 10 );
				if ( '' !== $lock ) {
					$now = self::job();
					if ( $now ) { $now['kick'] = time(); self::save_job( $now ); }
					self::unlock( $lock );
					self::kick();
				}
			}
			$did = self::run_step( false );
		}
		$out = self::status();
		$out['wait'] = ! $did;
		if ( 'running' !== $out['state'] ) {
			if ( ! empty( $_POST['view'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked in guard().
				wp_cache_delete( self::REPORT, 'options' );
				$out['report'] = self::for_screen( get_option( self::REPORT, null ) );
				self::mark_seen();
			} else {
				$out['note'] = self::note();
			}
		}
		wp_send_json_success( $out );
	}

	const NEW_ADMIN = 'Administrator account created in the last 30 days. Make sure you know this account.';

	/**
	 * Adds a finding.
	 *
	 * @param array       $job    Scan job.
	 * @param string      $sev    critical|suspicious.
	 * @param string      $where  File path or database place.
	 * @param string      $what   Technical message. Part of the key, so do not reword existing ones.
	 * @param string      $snip   Matched text.
	 * @param string      $layer  Where it was found.
	 * @param string|null $hash   MD5 of the content (used by ignores saved before 1.6.0).
	 * @param string      $legacy Older message for the same finding, so earlier ignores keep working.
	 * @param string|null $sha    SHA-256 of the content (used by "It's safe").
	 * @param int         $post   Post ID, for "View post".
	 */
	private static function add( &$job, $sev, $where, $what, $snip = '', $layer = '', $hash = null, $legacy = '', $sha = null, $post = 0 ) {
		if ( null === $hash ) {
			$abs  = self::abs( $where );
			$file = ! in_array( $layer, array( 'database', 'admin' ), true ) && is_file( $abs );
			$hash = $file ? (string) md5_file( $abs ) : md5( (string) $snip );
			$sha  = $file ? (string) hash_file( 'sha256', $abs ) : hash( 'sha256', (string) $snip );
		}
		$f = array( 's' => $sev, 'w' => $where, 'm' => $what, 'x' => mb_substr( self::mask( (string) $snip ), 0, 160 ), 'l' => $layer, 'k' => md5( $where . '|' . ( '' !== $legacy ? $legacy : $what ) ), 'h' => $hash, 'h2' => (string) $sha );
		if ( $post ) { $f['p'] = $post; }
		// Safe and ignored results do not use up the limit. Critical results get extra room.
		if ( ! self::state( $f ) ) {
			if ( $job['open'] >= ( 'critical' === $sev ? 2 * self::MAX_FINDINGS : self::MAX_FINDINGS ) ) { $job['more']++; return; }
			$job['open']++;
		}
		$job['findings'][] = $f;
	}

	/** Remembers a code file that could not be checked, so the report never hides it. */
	private static function not_checked( &$job, $rel, $why ) {
		$job['nocheck_n'][ $why ]++;
		if ( count( $job['nocheck'] ) < 200 ) { $job['nocheck'][] = array( 'w' => $rel, 'y' => $why ); }
	}

	/* ---------------------------------------------------------- safe and ignored results */

	/** The saved decision for a finding, or null when it is open. Everything except "always" ends when the content changes. */
	private static function state( $f, $ign = null ) {
		$ign = null === $ign ? (array) get_option( self::IGNORE, array() ) : $ign;
		if ( empty( $f['k'] ) || ! isset( $ign[ $f['k'] ]['mode'] ) ) { return null; }
		$i = $ign[ $f['k'] ];
		if ( 'always' === $i['mode'] ) { return $i; }
		if ( 'safe' === $i['mode'] && ! empty( $i['h2'] ) && ! empty( $f['h2'] ) ) {
			return hash_equals( (string) $i['h2'], (string) $f['h2'] ) ? $i : null;
		}
		return ! empty( $i['h'] ) && isset( $f['h'] ) && hash_equals( (string) $i['h'], (string) $f['h'] ) ? $i : null;
	}

	/** Splits results into open, safe and ignored. */
	public static function apply_ignores( $report ) {
		if ( ! is_array( $report ) ) { return $report; }
		$all = array();
		foreach ( array( 'findings', 'safe', 'ignored' ) as $b ) {
			if ( ! empty( $report[ $b ] ) ) { $all = array_merge( $all, (array) $report[ $b ] ); }
		}
		$ign  = (array) get_option( self::IGNORE, array() );
		$out  = array( 'findings' => array(), 'safe' => array(), 'ignored' => array() );
		$crit = 0;
		foreach ( $all as $f ) {
			if ( empty( $f['k'] ) ) { $f['k'] = md5( $f['w'] . '|' . $f['m'] ); }
			unset( $f['ig'] );
			$i = self::state( $f, $ign );
			if ( $i ) {
				$f['ig'] = array( 'mode' => $i['mode'], 'by' => $i['by'], 't' => (int) $i['t'] );
				$out[ 'safe' === $i['mode'] ? 'safe' : 'ignored' ][] = $f;
			} else {
				if ( 'critical' === $f['s'] ) { $crit++; }
				$out['findings'][] = $f;
			}
		}
		$report             = array_merge( $report, $out );
		$report['total']    = count( $out['findings'] );
		$report['critical'] = $crit;
		return $report;
	}

	private static function is_admin_finding( $f ) {
		return self::NEW_ADMIN === $f['m'];
	}

	/** Finds a result in the last saved report. Only the key comes from the browser. */
	private static function saved_finding( $report ) {
		$k = isset( $_POST['k'] ) ? sanitize_key( wp_unslash( $_POST['k'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked in guard().
		if ( 32 !== strlen( $k ) || ! is_array( $report ) ) { return null; }
		foreach ( array( 'findings', 'safe', 'ignored' ) as $b ) {
			foreach ( isset( $report[ $b ] ) ? (array) $report[ $b ] : array() as $f ) {
				if ( isset( $f['k'] ) && $f['k'] === $k ) { return $f; }
			}
		}
		return null;
	}

	public static function ajax_ignore() {
		self::guard();
		$mode = isset( $_POST['mode'] ) ? sanitize_key( wp_unslash( $_POST['mode'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked in guard().
		$r    = get_option( self::REPORT );
		if ( ! in_array( $mode, array( 'safe', 'change', 'always', 'restore' ), true ) ) {
			wp_send_json_error( array( 'message' => __( 'Bad request.', 'fwm-security-shield' ) ), 400 );
		}
		$f = self::saved_finding( $r );
		if ( ! $f ) { wp_send_json_error( array( 'message' => __( 'This result is not in the last report. Scan again.', 'fwm-security-shield' ) ), 404 ); }
		$ign = (array) get_option( self::IGNORE, array() );
		if ( 'restore' === $mode ) {
			unset( $ign[ $f['k'] ] );
		} else {
			if ( self::is_admin_finding( $f ) && 'safe' !== $mode && empty( $f['ig'] ) && ! self::undo_ok( $f['k'], $mode ) ) {
				wp_send_json_error( array( 'message' => __( 'Bad request.', 'fwm-security-shield' ) ), 400 );
			}
			$u = wp_get_current_user();
			unset( $ign[ $f['k'] ] ); // Newest last, so the size limit below drops the oldest.
			$ign[ $f['k'] ] = array( 'mode' => $mode, 'h' => isset( $f['h'] ) ? (string) $f['h'] : '', 'h2' => isset( $f['h2'] ) ? (string) $f['h2'] : '', 'by' => $u->display_name ? $u->display_name : $u->user_login, 't' => time() );
		}
		if ( count( $ign ) > 5000 ) { $ign = array_slice( $ign, -5000, null, true ); }
		if ( 'restore' === $mode && ! empty( $f['ig'] ) ) { set_transient( 'fwmss_undo_' . get_current_user_id(), $f['k'] . '|' . $f['ig']['mode'], 10 * MINUTE_IN_SECONDS ); }
		update_option( self::IGNORE, $ign, false );
		$r = self::apply_ignores( $r );
		update_option( self::REPORT, $r, false );
		wp_send_json_success( array( 'report' => self::for_screen( $r ) ) );
	}

	/** New administrators can only be confirmed, but an older ignore may be put back with Undo. */
	private static function undo_ok( $k, $mode ) {
		return get_transient( 'fwmss_undo_' . get_current_user_id() ) === $k . '|' . $mode;
	}

	/* ---------------------------------------------------------- what the screen shows */

	/** Adds readable texts and drops the hashes. */
	public static function for_screen( $report ) {
		$report = self::apply_ignores( $report );
		if ( ! is_array( $report ) ) { return null; }
		foreach ( array( 'findings', 'safe', 'ignored' ) as $b ) {
			foreach ( $report[ $b ] as $n => $f ) {
				$report[ $b ][ $n ] = array_merge( array_diff_key( $f, array( 'h' => 1, 'h2' => 1 ) ), self::describe( $f ) );
			}
		}
		$report['skip'] = self::skipped_groups( isset( $report['skipped'] ) ? (array) $report['skipped'] : array() );
		return $report;
	}

	/** Skipped tables for the screen: log tables grouped by plugin, and tables that could not be checked. */
	private static function skipped_groups( $list ) {
		global $wpdb;
		$logs  = array();
		$other = array();
		$n     = 0;
		foreach ( $list as $s ) {
			if ( ! preg_match( '/^(\S+) \(log or cache table/', (string) $s, $m ) ) { $other[] = (string) $s; continue; }
			$n++;
			$t    = 0 === strpos( $m[1], $wpdb->prefix ) ? substr( $m[1], strlen( $wpdb->prefix ) ) : $m[1];
			$name = __( 'Other', 'fwm-security-shield' );
			foreach ( array( 'wf' => 'Wordfence', 'litespeed_' => 'LiteSpeed Cache', 'woocommerce_' => 'WooCommerce', 'wc_' => 'WooCommerce', 'redirection_' => 'Redirection', 'wpmailsmtp_' => 'WP Mail SMTP', 'statistics_' => 'WP Statistics', 'aiowps_' => 'All-In-One Security', 'fwmss_' => 'FWM Security' ) as $p => $label ) {
				if ( 0 === strpos( strtolower( $t ), $p ) ) { $name = $label; break; }
			}
			$logs[ $name ][] = $t;
		}
		uasort( $logs, function ( $a, $b ) { return count( $b ) - count( $a ); } );
		$out = array();
		foreach ( $logs as $name => $t ) { $out[] = array( $name, $t ); }
		return array( 'n' => $n, 'logs' => $out, 'other' => $other );
	}

	/** Texts for admin.js. */
	public static function texts() {
		return array(
			/* translators: %1$s: percentage, for example 45%. */
			'running'   => __( 'Malware scan is running: %1$s', 'fwm-security-shield' ),
			/* translators: 1: checked files, 2: all files. */
			'files'     => __( '%1$s / %2$s files', 'fwm-security-shield' ),
			'prep'      => __( 'Preparing…', 'fwm-security-shield' ),
			'prepNow'   => __( 'Listing files and loading official checksums…', 'fwm-security-shield' ),
			'dbNow'     => __( 'Checking the database…', 'fwm-security-shield' ),
			'ready'     => __( 'Ready', 'fwm-security-shield' ),
			'start'     => __( 'Start scan', 'fwm-security-shield' ),
			'viewScan'  => __( 'View scan', 'fwm-security-shield' ),
			'viewRes'   => __( 'View result', 'fwm-security-shield' ),
			'stopped'   => __( 'Scan stopped. You can start a new scan at any time.', 'fwm-security-shield' ),
			'lost'      => __( 'No answer from the server. The scan may still be running. Reload this page to see it.', 'fwm-security-shield' ),
			'found'     => __( 'Results Found', 'fwm-security-shield' ),
			'safe'      => __( 'Safe Results', 'fwm-security-shield' ),
			'ignored'   => __( 'Ignored Results', 'fwm-security-shield' ),
			'clean'     => __( 'Clean', 'fwm-security-shield' ),
			'issue1'    => __( 'issue found', 'fwm-security-shield' ),
			'issues'    => __( 'issues found', 'fwm-security-shield' ),
			'review'    => __( 'to review', 'fwm-security-shield' ),
			'hClean'    => __( 'Your site is clean', 'fwm-security-shield' ),
			/* translators: 1: number of issues, 2: number of critical issues. */
			'hBad1'     => __( '%1$s issue found, %2$s critical', 'fwm-security-shield' ),
			/* translators: 1: number of issues, 2: number of critical issues. */
			'hBad'      => __( '%1$s issues found, %2$s critical', 'fwm-security-shield' ),
			/* translators: %1$s: number of items. */
			'hWarn1'    => __( '%1$s item to review, nothing critical', 'fwm-security-shield' ),
			/* translators: %1$s: number of items. */
			'hWarn'     => __( '%1$s items to review, nothing critical', 'fwm-security-shield' ),
			'all'       => __( 'All', 'fwm-security-shield' ),
			'critical'  => __( 'Critical', 'fwm-security-shield' ),
			'suspicious' => __( 'Suspicious', 'fwm-security-shield' ),
			'bSafe'     => __( 'SAFE', 'fwm-security-shield' ),
			'bIgnored'  => __( 'IGNORED', 'fwm-security-shield' ),
			'none'      => __( 'No new issues have been found.', 'fwm-security-shield' ),
			'noSafe'    => __( 'Nothing is marked as safe.', 'fwm-security-shield' ),
			'noIgn'     => __( 'Nothing is ignored.', 'fwm-security-shield' ),
			/* translators: %1$s: date. */
			'foundOn'   => __( 'Found %1$s', 'fwm-security-shield' ),
			'filename'  => __( 'Filename', 'fwm-security-shield' ),
			'location'  => __( 'Location', 'fwm-security-shield' ),
			'type'      => __( 'Type', 'fwm-security-shield' ),
			'what'      => __( 'Found', 'fwm-security-shield' ),
			'details'   => __( 'Details', 'fwm-security-shield' ),
			'matched'   => __( 'Matched text', 'fwm-security-shield' ),
			'email'     => __( 'Email', 'fwm-security-shield' ),
			'viewFile'  => __( 'View file', 'fwm-security-shield' ),
			'viewPost'  => __( 'View post', 'fwm-security-shield' ),
			'viewText'  => __( 'View text', 'fwm-security-shield' ),
			'fix'       => __( 'Get this fixed', 'fwm-security-shield' ),
			'itsSafe'   => __( "It's safe", 'fwm-security-shield' ),
			'always'    => __( 'Always ignore', 'fwm-security-shield' ),
			'iKnow'     => __( 'I know this account', 'fwm-security-shield' ),
			'back'      => __( 'Move back to Results Found', 'fwm-security-shield' ),
			'bySafe'    => __( 'Marked as safe until it changes', 'fwm-security-shield' ),
			'byAdmin'   => __( 'You confirmed that you know this account.', 'fwm-security-shield' ),
			'byAlways'  => __( 'Always ignored', 'fwm-security-shield' ),
			'byChange'  => __( 'Ignored until it changes', 'fwm-security-shield' ),
			/* translators: %1$s: user name. */
			'by'        => __( 'by %1$s', 'fwm-security-shield' ),
			'toSafe'    => __( 'Moved to Safe Results.', 'fwm-security-shield' ),
			'toIgn'     => __( 'Moved to Ignored Results.', 'fwm-security-shield' ),
			'toFound'   => __( 'Moved back to Results Found.', 'fwm-security-shield' ),
			'undo'      => __( 'Undo', 'fwm-security-shield' ),
			'readonly'  => __( 'Read only. The code is shown as text and never runs. Passwords and keys are hidden.', 'fwm-security-shield' ),
			/* translators: 1: first line, 2: last line, 3: number of lines. */
			'lines'     => __( 'Lines %1$s to %2$s of %3$s.', 'fwm-security-shield' ),
			'edit'      => __( 'Open in the editor', 'fwm-security-shield' ),
			'close'     => __( 'Close', 'fwm-security-shield' ),
			'loading'   => __( 'Loading…', 'fwm-security-shield' ),
			/* translators: %1$s: number of files. */
			'nc1'       => __( '%1$s file was not checked.', 'fwm-security-shield' ),
			/* translators: %1$s: number of files. */
			'nc'        => __( '%1$s files were not checked.', 'fwm-security-shield' ),
			/* translators: %1$s: number of files. */
			'ncBig'     => __( '%1$s larger than 3 MB.', 'fwm-security-shield' ),
			/* translators: %1$s: number of files. */
			'ncRead'    => __( '%1$s could not be read.', 'fwm-security-shield' ),
			/* translators: %1$s: number of files. */
			'ncHard'    => __( '%1$s too complex for the pattern check.', 'fwm-security-shield' ),
			/* translators: %1$s: number of database tables. */
			'sk1'       => __( '%1$s log or cache table skipped.', 'fwm-security-shield' ),
			/* translators: %1$s: number of database tables. */
			'sk'        => __( '%1$s log and cache tables skipped.', 'fwm-security-shield' ),
			'skWhy'     => __( 'They hold no page content, so this is normal.', 'fwm-security-shield' ),
			/* translators: %1$s: number of records. */
			'skAi'      => __( '%1$s saved records of the Novamira AI plugin hold code as text. It never runs, so they are not reported.', 'fwm-security-shield' ),
			'skShow'    => __( 'View list', 'fwm-security-shield' ),
			'skHide'    => __( 'Hide list', 'fwm-security-shield' ),
			/* translators: %1$s: table names. */
			'skOther'   => __( 'Database tables that were not fully checked: %1$s', 'fwm-security-shield' ),
			'sFiles'    => __( 'files scanned', 'fwm-security-shield' ),
			'sCore'     => __( 'core files checked', 'fwm-security-shield' ),
			'sPlugins'  => __( 'plugins checked', 'fwm-security-shield' ),
			'sTables'   => __( 'database tables checked', 'fwm-security-shield' ),
			'ncShow'    => __( 'Show files', 'fwm-security-shield' ),
			'ownNo'     => __( "This plugin's own files were not checked, because the official checksums could not be loaded.", 'fwm-security-shield' ),
			/* translators: %1$s: folder names. */
			'partly'    => __( 'Very large folders, only partly checked: %1$s', 'fwm-security-shield' ),
			/* translators: %1$s: number of results. */
			'more'      => __( '%1$s more results are not listed. Handle the results below, then scan again.', 'fwm-security-shield' ),
			'helpBad'   => __( 'Need help removing this malware?', 'fwm-security-shield' ),
			'helpBad2'  => __( 'This scanner only reports. Fix the items manually, then scan again. For a full manual scan and cleanup by experts, contact Fix WP Malware.', 'fwm-security-shield' ),
			'helpOk'    => __( 'Want a full manual check?', 'fwm-security-shield' ),
			'helpOk2'   => __( 'For a full manual scan and cleanup by experts, contact Fix WP Malware.', 'fwm-security-shield' ),
			'helpBtn'   => __( 'Get a full scan', 'fwm-security-shield' ),
			'fail'      => __( 'Could not save.', 'fwm-security-shield' ),
		);
	}

	/** Title, type and explanation in plain language. */
	private static function describe( $f ) {
		$w  = (string) $f['w'];
		$m  = (string) $f['m'];
		$l  = isset( $f['l'] ) ? (string) $f['l'] : '';
		$is = function ( $start ) use ( $m ) { return 0 === strpos( $m, $start ); };
		$o  = array( 'a' => 0, 'f' => self::abs( $w ) );

		if ( self::is_admin_finding( $f ) ) {
			return array(
				'a'  => 1,
				'f'  => '',
				't'  => __( 'New administrator account', 'fwm-security-shield' ),
				'ty' => __( 'User account, administrator', 'fwm-security-shield' ),
				'de' => __( 'Hackers often create administrator accounts to get back in. If you do not know this account, delete it on the WordPress Users screen and change all passwords.', 'fwm-security-shield' ),
			);
		}
		if ( 'database' === $l ) {
			$o['f']  = '';
			$post    = ! empty( $f['p'] );
			$o['ty'] = $post ? __( 'Database, post or page', 'fwm-security-shield' ) : __( 'Database', 'fwm-security-shield' );
			if ( $is( 'Spam' ) ) {
				$o['t']  = $post ? __( 'Possible spam in a post or page', 'fwm-security-shield' ) : __( 'Possible spam in the database', 'fwm-security-shield' );
				$o['de'] = __( 'Words that are common in spam were found in hidden text or in a link to another site. If you added this yourself, mark it as safe.', 'fwm-security-shield' );
			} elseif ( $is( 'Site address' ) ) {
				$o['t']  = __( 'The site address looks wrong', 'fwm-security-shield' );
				$o['de'] = __( 'Hackers change the site address to send visitors to another site. Check it in Settings > General.', 'fwm-security-shield' );
			} else {
				$o['t']  = $post ? __( 'Script or hidden code in a post or page', 'fwm-security-shield' ) : __( 'Script or hidden code in the database', 'fwm-security-shield' );
				$o['de'] = __( 'This text loads a script from another site or runs hidden code. If you added it yourself, for example a chat or booking widget, mark it as safe.', 'fwm-security-shield' );
			}
			return $o;
		}

		// Files.
		if ( self::is_in( $w, 'plugins' ) || self::is_in( $w, 'mu' ) ) {
			$o['ty'] = __( 'Plugin file', 'fwm-security-shield' );
		} elseif ( self::is_in( $w, 'themes' ) ) {
			$o['ty'] = __( 'Theme file', 'fwm-security-shield' );
		} elseif ( self::is_in( $w, 'uploads' ) ) {
			$o['ty'] = __( 'File in uploads', 'fwm-security-shield' );
		} elseif ( 'cache' === $l ) {
			$o['ty'] = __( 'File in a cache or backup folder', 'fwm-security-shield' );
		} elseif ( 'core' === $l ) {
			$o['ty'] = __( 'File in a WordPress core folder', 'fwm-security-shield' );
		} else {
			$o['ty'] = __( 'Other file in the website folder', 'fwm-security-shield' );
		}

		if ( 'own' === $l ) {
			$o['t']  = $is( 'Unknown' ) ? __( 'Unknown file in this security plugin', 'fwm-security-shield' ) : __( 'A file of this security plugin was changed', 'fwm-security-shield' );
			$o['de'] = __( 'It does not match the official release. Install FWM Security again to get clean files.', 'fwm-security-shield' );
		} elseif ( 'backup' === $l ) {
			$o['t']  = __( 'Sensitive backup file in a public folder', 'fwm-security-shield' );
			$o['ty'] = __( 'Backup of the WordPress settings file', 'fwm-security-shield' );
			$o['de'] = __( 'This is not malware. The file holds your database password and secret keys. If you do not need it, remove it from the website folder.', 'fwm-security-shield' );
		} elseif ( $is( 'WordPress core file' ) ) {
			$o['t']  = __( 'A WordPress core file was changed', 'fwm-security-shield' );
			$o['de'] = __( 'It is not the same as the official WordPress copy. "Re-install version" on Dashboard > Updates puts the official files back.', 'fwm-security-shield' );
		} elseif ( $is( 'Unknown PHP file' ) ) {
			$o['t']  = __( 'Unknown file in a WordPress core folder', 'fwm-security-shield' );
			$o['de'] = __( 'This file is not part of WordPress. Hackers often hide files between the official ones.', 'fwm-security-shield' );
		} elseif ( $is( 'Plugin file was changed' ) ) {
			$o['t']  = __( 'A plugin file was changed', 'fwm-security-shield' );
			$o['de'] = __( 'It is not the same as the official copy on wordpress.org. Installing the plugin again puts the official file back.', 'fwm-security-shield' );
		} elseif ( $is( 'Extra PHP file in' ) ) {
			$o['t']  = __( 'Malware code in an extra plugin file', 'fwm-security-shield' );
			$o['de'] = __( 'This file is not part of the official plugin and contains code that hackers use.', 'fwm-security-shield' );
		} elseif ( $is( 'Extra PHP file' ) ) {
			$o['t']  = __( 'Extra file in a plugin folder', 'fwm-security-shield' );
			$o['de'] = __( 'This file is not part of the official plugin. If you or your developer added it, mark it as safe.', 'fwm-security-shield' );
		} elseif ( $is( 'PHP file in the uploads' ) ) {
			$o['t']  = __( 'Malware code in an uploaded file', 'fwm-security-shield' );
			$o['de'] = __( 'This file contains code that hackers use. The uploads folder should only hold media.', 'fwm-security-shield' );
		} elseif ( $is( 'PHP file inside the uploads' ) ) {
			$o['t']  = __( 'PHP file in the uploads folder', 'fwm-security-shield' );
			$o['de'] = __( 'WordPress does not normally keep PHP files here. If a plugin you trust made it, mark it as safe.', 'fwm-security-shield' );
		} elseif ( $is( 'PHP code hidden' ) ) {
			$o['t']  = __( 'PHP code hidden in another type of file', 'fwm-security-shield' );
			$o['de'] = __( 'Images and text files should not contain PHP code. Hackers use this to hide malware.', 'fwm-security-shield' );
		} elseif ( '.htaccess' === strtolower( basename( $w ) ) ) {
			$o['t']  = __( 'Dangerous rule in an .htaccess file', 'fwm-security-shield' );
			$o['de'] = __( 'This server rule can redirect visitors or run hidden files.', 'fwm-security-shield' );
		} elseif ( 'suspicious' === $f['s'] ) {
			$o['t']  = __( 'Hard to read code in a file', 'fwm-security-shield' );
			$o['de'] = __( 'The code is written in a way that hides what it does. Some paid plugins and themes do this too. If you trust this file, mark it as safe.', 'fwm-security-shield' );
		} elseif ( 'cache' === $l ) {
			$o['t']  = __( 'Malware code in a cache or backup folder', 'fwm-security-shield' );
			$o['de'] = __( 'This file contains code that hackers use. These folders are a common hiding place.', 'fwm-security-shield' );
		} else {
			$o['t']  = self::is_in( $w, 'plugins' ) ? __( 'Malware code found in a plugin file', 'fwm-security-shield' ) : ( self::is_in( $w, 'themes' ) ? __( 'Malware code found in a theme file', 'fwm-security-shield' ) : __( 'Malware code found in a file', 'fwm-security-shield' ) );
			$o['de'] = __( 'This file contains code that hackers often use. If you know this file and trust it, mark it as safe.', 'fwm-security-shield' );
		}
		return $o;
	}

	/* ---------------------------------------------------------- view (read only) */

	/** Hides passwords and keys before anything is shown. */
	private static function mask( $c ) {
		$q = '(["\'])(?:\\\\.|(?!\\2)[^\\\\\n])*\\2';
		$c = (string) preg_replace( '/(define\s*\(\s*["\'](?:DB_(?:NAME|USER|PASSWORD|HOST)|\w*(?:PASS|PASSWORD|SECRET|TOKEN|KEY|SALT))["\']\s*,\s*)' . $q . '/i', '$1\'••••••••\'', $c );
		return (string) preg_replace( '/((?:\$\w*|["\']\w*)(?:pass|password|passwd|secret|token|api_?key)["\']?\s*(?:=>|=|:)\s*)' . $q . '/i', '$1\'••••••••\'', $c );
	}

	/** Shows a reported file or post as plain text. The path comes from the saved report, never from the browser. */
	public static function ajax_view() {
		self::guard();
		$f = self::saved_finding( get_option( self::REPORT ) );
		if ( ! $f || self::is_admin_finding( $f ) ) { wp_send_json_error( array( 'message' => __( 'This result is not in the last report. Scan again.', 'fwm-security-shield' ) ), 404 ); }
		$hit = preg_match( '/^line (\d+):/', (string) $f['x'], $m ) ? (int) $m[1] : 0;
		$edit = '';
		if ( isset( $f['l'] ) && 'database' === $f['l'] ) {
			$post = empty( $f['p'] ) ? null : get_post( (int) $f['p'] );
			$text = $post ? $post->post_content : preg_replace( '/^line \d+: /', '', (string) $f['x'] );
			$edit = $post ? (string) get_edit_post_link( $post->ID, 'raw' ) : '';
			$hit  = $post ? $hit : 1;
		} else {
			$abs = realpath( self::abs( $f['w'] ) );
			$ok  = false;
			foreach ( self::roots() as $root ) { $ok = $ok || ( $abs && 0 === strpos( wp_normalize_path( $abs ), $root . '/' ) ); }
			if ( ! $ok || ! is_file( $abs ) || ! is_readable( $abs ) ) {
				wp_send_json_error( array( 'message' => __( 'This file does not exist any more, or it cannot be read.', 'fwm-security-shield' ) ), 404 );
			}
			$text = (string) file_get_contents( $abs, false, null, 0, self::MAX_SIZE ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		}
		$all   = explode( "\n", self::mask( wp_check_invalid_utf8( $text ) === $text ? $text : mb_convert_encoding( $text, 'UTF-8', 'ISO-8859-1' ) ) );
		$n     = count( $all );
		$from  = $n > 500 ? max( 0, min( $n - 500, $hit - 250 ) ) : 0;
		$lines = array();
		foreach ( array_slice( $all, $from, 500, true ) as $i => $line ) {
			$line    = rtrim( $line, "\r" );
			$lines[] = array( $i + 1, mb_strlen( $line ) > 600 ? mb_substr( $line, 0, 600 ) . ' …' : $line, $i + 1 === $hit ? 1 : 0 );
		}
		wp_send_json_success( array( 'w' => $f['w'], 'lines' => $lines, 'total' => $n, 'edit' => $edit ) );
	}

	private static function step_files( $job, $t0 ) {
		$dir  = self::dir();
		$key  = preg_replace( '/[^A-Za-z0-9]/', '', (string) $job['key'] );
		if ( ! is_file( $dir . 'files-' . $key . '.txt' ) || ! is_file( $dir . 'sums-' . $key . '.json' ) ) {
			$job['error'] = __( 'The work files of this scan were removed. Start a new scan.', 'fwm-security-shield' );
			return $job;
		}
		$sums = json_decode( (string) file_get_contents( $dir . 'sums-' . $key . '.json' ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$core = isset( $sums['core'] ) ? $sums['core'] : array();
		$plug = isset( $sums['plugins'] ) ? $sums['plugins'] : array();
		$own  = isset( $sums['own'] ) ? $sums['own'] : array();
		$code_only = self::code_only_dirs();
		$own_dir   = self::rel( WP_PLUGIN_DIR . '/' . basename( FWMSS_DIR ) ) . '/';
		$plug_dir  = self::rel( WP_PLUGIN_DIR ) . '/';
		$sigs = self::signatures();
		$fh   = fopen( $dir . 'files-' . $key . '.txt', 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		fseek( $fh, $job['offset'] );
		$official = array_flip( $job['official'] );
		while ( microtime( true ) - $t0 < 8 && false !== ( $line = fgets( $fh ) ) ) {
			$rel = rtrim( $line, "\n" );
			$job['pos']++;
			$job['now'] = $rel;
			$abs = self::abs( $rel );
			$ext   = strtolower( pathinfo( $rel, PATHINFO_EXTENSION ) );
			$base  = strtolower( basename( $rel ) );
			$isphp = in_array( $ext, self::PHP_EXT, true );
			$type  = $isphp ? 'php' : ( '.htaccess' === $base ? 'htaccess' : ( 'js' === $ext ? 'js' : ( in_array( $ext, array( 'html', 'htm' ), true ) ? 'html' : '' ) ) );
			if ( ! is_file( $abs ) ) { continue; } // Removed since the scan started.
			if ( ! is_readable( $abs ) ) {
				if ( '' !== $type ) { self::not_checked( $job, $rel, 'read' ); }
				continue;
			}

			// 0. This plugin itself: compared with its official release, never with patterns (it holds the patterns).
			if ( 0 === strpos( $rel, $own_dir ) ) {
				if ( $own && ( $isphp || 'js' === $ext ) ) {
					$of = substr( $rel, strlen( $own_dir ) );
					if ( ! isset( $own[ $of ] ) || ! in_array( hash_file( 'sha256', $abs ), (array) $own[ $of ], true ) ) {
						self::add( $job, 'critical', $rel, isset( $own[ $of ] ) ? 'FWM Security file was changed. It does not match the official release.' : 'Unknown file inside the FWM Security plugin.', '', 'own' );
					}
				}
				continue;
			}
			$in_core = 0 === strpos( $rel, 'wp-admin/' ) || 0 === strpos( $rel, WPINC . '/' ) || ( false === strpos( $rel, '/' ) && 0 === strpos( $base, 'wp-' ) );

			// 1. Core checksums.
			// Bundled themes and plugins (Twenty Twenty-Five, Akismet...) update on their own, so their files are
			// pattern-scanned below instead of being compared with the copy that shipped with WordPress.
			if ( $job['core_ok'] && isset( $core[ $rel ] ) && ! self::is_in( $rel, 'content' ) ) {
				$job['core_n']++;
				if ( ! in_array( md5_file( $abs ), (array) $core[ $rel ], true ) && ( $isphp || in_array( $ext, array( 'js', 'html', 'htm' ), true ) ) ) {
					$job['core_bad']++;
					self::add( $job, 'critical', $rel, 'WordPress core file was changed. It does not match the official copy.', '', 'core' );
				}
				continue;
			}
			// Copies of wp-config.php hold the database password. They are a leak risk, not malware.
			if ( false === strpos( $rel, '/' ) && 'wp-config.php' !== $rel && preg_match( '/^\.?wp-config.*(\.(php|bak|old|orig|original|save|txt|swp|swo)|~|_bak)$/', $base ) && filesize( $abs ) < 200000 ) {
				if ( false !== strpos( (string) file_get_contents( $abs ), 'DB_PASSWORD' ) && ! self::match_file( $abs, 'php', $sigs ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
					self::add( $job, 'suspicious', $rel, 'Copy of wp-config.php in a public folder. It holds the database password.', '', 'backup', null, 'Unknown PHP file inside WordPress core. Core folders should only hold official files.' );
					continue;
				}
			}
			if ( $job['core_ok'] && $in_core && $isphp && 'wp-config.php' !== $rel ) {
				self::add( $job, 'critical', $rel, 'Unknown PHP file inside WordPress core. Core folders should only hold official files.', '', 'core' );
				continue;
			}

			// 2. wordpress.org plugin checksums.
			$in_plugin = 0 === strpos( $rel, $plug_dir ) ? strtok( substr( $rel, strlen( $plug_dir ) ), '/' ) : '';
			if ( isset( $official[ $in_plugin ] ) ) {
				if ( isset( $plug[ $rel ] ) ) {
					if ( ( $isphp || 'js' === $ext ) && ! in_array( md5_file( $abs ), (array) $plug[ $rel ], true ) ) {
						self::add( $job, 'critical', $rel, 'Plugin file was changed. It does not match the official copy on wordpress.org.', '', 'plugin' );
					}
					continue;
				}
				if ( $isphp ) {
					$hit = self::match_file( $abs, 'php', $sigs, $job, $rel );
					if ( ! $hit && self::is_guard_file( $abs, $base ) ) { continue; }
					self::add( $job, $hit ? 'critical' : 'suspicious', $rel, $hit ? 'Extra PHP file in a wordpress.org plugin with malware code: ' . $hit[1] : 'Extra PHP file that is not part of this wordpress.org plugin.', $hit ? $hit[2] : '', 'plugin' );
					continue;
				}
				// Other extra files (images, .htaccess, scripts) go on to the pattern check below.
			}

			// 3. Uploads: PHP should never be here.
			if ( $isphp && self::is_in( $rel, 'uploads' ) ) {
				$hit = self::match_file( $abs, 'php', $sigs, $job, $rel );
				if ( ! $hit && self::is_guard_file( $abs, $base ) ) { continue; }
				self::add( $job, $hit ? 'critical' : 'suspicious', $rel, $hit ? 'PHP file in the uploads folder with malware code: ' . $hit[1] : 'PHP file inside the uploads folder. Uploads should only hold media.', $hit ? $hit[2] : '', 'uploads' );
				continue;
			}

			// 4. Pattern scan for everything else.
			if ( in_array( $ext, array( 'ico', 'png', 'jpg', 'gif', 'txt' ), true ) && filesize( $abs ) < 300000 ) {
				$head = (string) file_get_contents( $abs, false, null, 0, 4096 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
				if ( 'txt' === $ext && false !== stripos( $head, '<?php' ) ) {
					// Text files cannot run on their own: code samples and licence headers are fine, risky code is not.
					$hit = self::match_file( $abs, 'php', $sigs );
					if ( $hit || self::risky_code( (string) file_get_contents( $abs ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
						self::add( $job, $hit ? 'critical' : 'suspicious', $rel, 'PHP code hidden in a .txt file.', $hit ? $hit[2] : '', 'pattern' );
					}
				} elseif ( false !== stripos( $head, '<?php' ) ) {
					self::add( $job, 'critical', $rel, 'PHP code hidden in a .' . $ext . ' file.', '', 'pattern' );
				}
				continue;
			}
			if ( '' === $type ) { continue; }
			$hit = self::match_file( $abs, $type, self::is_wordfence_data( $rel, $abs, $type ) ? self::sigs_for_data( $sigs ) : $sigs, $job, $rel );
			if ( $hit ) {
				self::add( $job, $hit[0], $rel, $hit[1], $hit[2], self::in_dirs( $rel, $code_only ) ? 'cache' : 'pattern' );
			}
		}
		$job['offset'] = ftell( $fh );
		$eof           = feof( $fh ) || $job['pos'] >= $job['total'];
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		if ( $eof ) {
			$job['phase'] = 'db';
			$job['now']   = 'Database';
		}
		return $job;
	}

	/** Empty index.php files that plugins drop in folders to stop directory listing ("Silence is golden"). */
	private static function is_guard_file( $abs, $base ) {
		if ( 'index.php' !== $base || filesize( $abs ) > 300 ) { return false; }
		$raw = (string) file_get_contents( $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === strpos( $raw, '<?' ) && false === stripos( $raw, '<script' ) ) { return true; } // Plain text only, no code.
		$c = preg_replace( '#/\*.*?\*/|//[^\n]*|\#[^\n]*#s', '', (string) file_get_contents( $abs ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$c = trim( preg_replace( '/\s+/', '', str_replace( array( '<?php', '?>' ), '', $c ) ) );
		return '' === $c || preg_match( '/^(echo|print)?[\'"][^\'"$<>]{0,60}[\'"];?$/', $c ) || preg_match( '/^(exit|die)(\(\))?;?$/', $c );
	}

	/**
	 * Signatures about running code. They only count when the match is real code, not when
	 * it sits in a comment or in quoted text (code examples, pattern lists of security tools).
	 */
	const CODE_SIGS = array( 'eval-b64', 'eval-input', 'exec-input', 'preg-e', 'var-func', 'upload-sh', 'admin-create', 'goto-obf' );

	/**
	 * Returns array( severity, name, snippet ) for the strongest match, or null.
	 * When $job is given, files that cannot be checked are added to its list.
	 */
	private static function match_file( $abs, $type, $sigs, &$job = null, $rel = '' ) {
		if ( filesize( $abs ) > self::MAX_SIZE ) {
			if ( null !== $job ) { self::not_checked( $job, $rel, 'big' ); }
			return null;
		}
		$c = (string) file_get_contents( $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( '' === $c ) { return null; }
		$hard = false;
		$hit  = self::match_code( $c, $type, $sigs, $hard );
		if ( ! $hit && $hard && null !== $job ) { self::not_checked( $job, $rel, 'hard' ); }
		return $hit;
	}

	/** Wordfence keeps its malware patterns, encoded, in the wflogs folder. Those files end before the data starts, so nothing in it can run. */
	private static function is_wordfence_data( $rel, $abs, $type ) {
		if ( 'php' !== $type || self::places()['content'][0] . '/wflogs' !== dirname( $rel ) || ! preg_match( '/^[a-z\-]+\.php$/', basename( $rel ) ) ) { return false; }
		$head = (string) file_get_contents( $abs, false, null, 0, 60 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		return 0 === strpos( $head, "<?php exit('Access denied'); __halt_compiler(); ?>" );
	}

	/** Patterns without the two that only say "this is encoded data". */
	private static function sigs_for_data( $sigs ) {
		return array_values( array_filter( $sigs, function ( $s ) { return ! in_array( $s[0], array( 'long-b64', 'hex-chain' ), true ); } ) );
	}

	/** Pattern check of a file's content. */
	public static function match_code( $c, $type, $sigs, &$hard = false ) {
		$best = null;
		$text = null;
		foreach ( $sigs as $s ) {
			if ( ! in_array( $type, explode( ',', $s[4] ), true ) ) { continue; }
			$ok = @preg_match( $s[2], $c, $m, PREG_OFFSET_CAPTURE ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- very large files can hit the backtrack limit.
			if ( false === $ok ) { $hard = true; continue; }
			if ( ! $ok ) { continue; }
			$at  = $m[0][1];
			$sev = $s[3];
			if ( 'hex-chain' === $s[0] ) {
				$at = self::real_hex( $c, $s[2] );
				if ( null === $at ) { continue; }
			} elseif ( 'php' === $type && 'fake-captcha' === $s[0] ) {
				if ( null === $text ) { $text = self::text_spans( $c ); }
				$at = self::real_captcha( $c, $s[2], $text );
				if ( null === $at ) { continue; }
			} elseif ( 'php' === $type && in_array( $s[0], self::CODE_SIGS, true ) ) {
				if ( null === $text ) { $text = self::text_spans( $c ); }
				$real = self::first_outside( $c, $s[2], $text );
				if ( null === $real ) {
					// Only quoted. Still report it when the file can write or run such text (droppers).
					if ( ! self::has_sink( $c ) ) { continue; }
					$sev = 'suspicious';
				} else {
					$at = $real;
				}
			}
			$hit = array( $sev, $s[1], self::snippet_at( $c, $at ) );
			if ( 'critical' === $sev ) { return $hit; }
			$best = $best ? $best : $hit;
		}
		// Comments between the function name and its bracket hide code from the patterns above.
		if ( 'php' === $type && strlen( $c ) < 1000000 && preg_match( '~\b(eval|assert|create_function|system|exec|shell_exec|passthru|popen|proc_open)\s*(\(\s*)?(/\*|//|\#)~i', $c ) ) {
			$plain = self::code_only( $c );
			foreach ( $sigs as $s ) {
				if ( in_array( $s[0], array( 'eval-b64', 'eval-input', 'exec-input' ), true ) && preg_match( $s[2], $plain, $m ) ) {
					return array( 'critical', $s[1], trim( preg_replace( '/\s+/', ' ', mb_substr( $m[0], 0, 140 ) ) ) );
				}
			}
		}
		return $best;
	}

	/** Position of a hex chain that is a payload. Character tables list every byte once (Symfony, League) and are skipped. */
	private static function real_hex( $c, $re ) {
		if ( ! preg_match_all( $re, $c, $all, PREG_OFFSET_CAPTURE ) ) { return null; }
		foreach ( $all[0] as $m ) {
			$b = str_split( strtolower( $m[0] ), 4 );
			if ( count( $b ) !== count( array_unique( $b ) ) ) { return $m[1]; }
		}
		return null;
	}

	/**
	 * Position of a fake captcha that visitors can see. Security tools name the trick in two
	 * separate texts ("verify you are human" here, "Win+R" in the next rule). That is not a page.
	 */
	private static function real_captcha( $c, $re, $spans ) {
		$from = 0;
		$copy = (bool) preg_match( '/clipboard\s*\.\s*writeText\s*\(|execCommand\s*\(\s*\\\\?[\'"]copy/i', $c );
		while ( preg_match( $re, $c, $m, PREG_OFFSET_CAPTURE, $from ) ) {
			$at  = $m[0][1];
			$end = $at + strlen( $m[0][0] ) - 1;
			$a   = null;
			$b   = null;
			foreach ( $spans as $s ) {
				if ( $s[0] <= $at && $at < $s[1] ) { $a = $s; }
				if ( $s[0] <= $end && $end < $s[1] ) { $b = $s; }
				if ( $s[0] > $end ) { break; }
			}
			if ( $copy || null === $a || null === $b || $a === $b ) { return $at; }
			$gap = substr( $c, $a[1], max( 0, $b[0] - $a[1] ) );
			if ( ! preg_match( '/[;{}]/', $gap ) || preg_match( '/\b(echo|print|printf|return)\b|\.=|\?>/i', $gap ) ) { return $at; }
			$from = $at + 1;
		}
		return null;
	}

	/** Start and end of every comment and quoted text in PHP code. */
	private static function text_spans( $c ) {
		$out = array();
		if ( strlen( $c ) > 1000000 || ! function_exists( 'token_get_all' ) ) { return $out; } // Treat every match as real code.
		$pos = 0;
		foreach ( token_get_all( $c ) as $t ) {
			$len = strlen( is_array( $t ) ? $t[1] : $t );
			if ( is_array( $t ) && in_array( $t[0], array( T_COMMENT, T_DOC_COMMENT, T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE ), true ) ) {
				$out[] = array( $pos, $pos + $len );
			}
			$pos += $len;
		}
		return $out;
	}

	/** Position of the first match that does not start in a comment or quoted text. */
	private static function first_outside( $c, $re, $spans ) {
		$from = 0;
		$i    = 0;
		$n    = count( $spans );
		while ( preg_match( $re, $c, $m, PREG_OFFSET_CAPTURE, $from ) ) {
			$at = $m[0][1];
			while ( $i < $n && $spans[ $i ][1] <= $at ) { $i++; }
			if ( $i >= $n || $at < $spans[ $i ][0] ) { return $at; }
			$from = $at + 1;
		}
		return null;
	}

	/** PHP code without comments, quoted text and HTML. */
	private static function code_only( $c ) {
		$o = '';
		if ( ! function_exists( 'token_get_all' ) ) { return $c; }
		foreach ( token_get_all( $c ) as $t ) {
			if ( ! is_array( $t ) ) { $o .= $t; continue; }
			if ( in_array( $t[0], array( T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML ), true ) ) { $o .= ' '; continue; }
			$o .= in_array( $t[0], array( T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE ), true ) ? "''" : $t[1];
		}
		return $o;
	}

	/** Can this code run or write text as code? */
	private static function has_sink( $c ) {
		return strlen( $c ) > 1000000 || (bool) preg_match( '/(?<![>:\w$])(eval|assert|create_function|file_put_contents|fwrite|fputs)\s*\(/i', self::code_only( $c ) );
	}

	/** Functions and input that make PHP in a text file worth a look. */
	private static function risky_code( $c ) {
		return (bool) preg_match( '/(?<![>:\w$])(eval|assert|create_function|base64_decode|gzinflate|gzuncompress|str_rot13|system|exec|shell_exec|passthru|popen|proc_open|file_put_contents|fwrite|fputs|move_uploaded_file|curl_exec|fsockopen|include|include_once|require|require_once|unlink|chmod|goto|wp_create_user|wp_insert_user|wp_set_auth_cookie)\b|\$_(POST|GET|REQUEST|COOKIE|FILES|SERVER)\b|\$\w+\s*\(|\$\{/i', self::code_only( $c ) );
	}

	private static function snippet_at( $c, $at ) {
		$line = substr_count( substr( $c, 0, $at ), "\n" ) + 1;
		return 'line ' . $line . ': ' . trim( (string) preg_replace( '/\s+/', ' ', wp_check_invalid_utf8( substr( $c, max( 0, $at - 20 ), 140 ), true ) ) );
	}

	/* ---------------------------------------------------------- database values */

	const DB_CODE = 'Injected script or code in the database.';
	const DB_SPAM = 'Spam keywords found (pharma, casino or similar).';

	/**
	 * Checks one database value. Articles may talk about malware, so code in a post only counts
	 * when a browser or a plugin would really run it, and spam words need hidden text or a link.
	 *
	 * @param string $v     Value.
	 * @param string $table Table name.
	 * @param array  $r     Row (may hold option_name, post_type, meta_key).
	 * @return array|null   array( severity, message, snippet ).
	 */
	public static function match_value( $v, $table, $r = array() ) {
		global $wpdb;
		$strong = '#(eval\s*\(\s*(atob|String\.fromCharCode|unescape|base64_decode)|document\.write\s*\(\s*unescape|String\.fromCharCode\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*\d+|base64_decode\s*\(|<script[^>]+src=[\'"]?https?://' . self::own_script() . '(?![^\'" >]*(google|gstatic|googletagmanager|facebook|cloudflare|jsdelivr|jquery|wp\.com|youtube|vimeo|hotjar|clarity\.ms|elementor|stripe|paypal|recaptcha)))#i';

		// Elementor keeps a text copy of each post for AI agents. Code examples in it are marked, not escaped.
		if ( isset( $r['meta_key'] ) && '_elementor_agents_inline_cache' === $r['meta_key'] ) {
			$v = (string) preg_replace( array( '#`CODE_OPEN`.*?`CODE_CLOSE`#s', '#```.*?```#s', '#`[^`\n]*`#' ), '', $v );
		}

		// Places that hold code or settings, not articles.
		$is_code = $table === $wpdb->options
			|| false !== stripos( $table, 'snippet' )
			|| ( isset( $r['post_type'] ) && preg_match( '/(snippet|wpcode|custom-css-js|xyz|php|script)/i', $r['post_type'] ) )
			|| preg_match( '/\[(insert_php|php|exec|allowphp|xyz-ips|run_php)\b/i', $v );
		if ( $is_code && preg_match( $strong, $v, $m, PREG_OFFSET_CAPTURE ) ) {
			return array( 'critical', self::DB_CODE, self::snippet_at( $v, $m[0][1] ) );
		}

		$at = self::running_code( $v, $strong );
		// Page builders store HTML inside JSON, where quotes and slashes are escaped.
		$n = $v;
		if ( null === $at && false !== strpos( $v, '\\' ) ) {
			$n  = str_ireplace( array( '\\/', '\\"', "\\'", '\\u003c', '\\u003e', '\\u0022', '\\u0027', '\\n' ), array( '/', '"', "'", '<', '>', '"', "'", "\n" ), $v );
			$at = self::running_code( $n, '' );
		}
		if ( null !== $at ) { return array( 'critical', self::DB_CODE, self::snippet_at( $n, $at ) ); }

		if ( $table !== $wpdb->options ) {
			$at = self::spam_at( $n );
			if ( null !== $at ) { return array( 'suspicious', self::DB_SPAM, self::snippet_at( $n, $at ) ); }
		}
		return null;
	}

	/**
	 * Position of spam, or null. Clear spam words count in a link to another site or near hidden text. Words that news
	 * articles use too (porn, casino) only count in hidden text, in the domain of a link, or as a typical spam phrase.
	 */
	private static function spam_at( $v ) {
		$clear  = 'viagra|cialis|levitra|kamagra|casino online|online casino|payday loans?|replica watches|xxx videos';
		$phrase = $clear . '|free porn|(?<!revenge )(?<!deepfake )(?<!child )porn (?:videos?|tube)';
		$domain = 'viagra|(?<![a-z])cialis(?!t|m)|(?:buy|cheap|generic|order|get|best)cialis|(?<!provin|offi|finan|commer|spe|so)cialis(?![a-z])|cialis(?=online|pills?|pharm|price|generic|\d)|levitra|kamagra|casino|payday-?loan|replica-?watch|porn(?!ic)';
		$host   = preg_quote( (string) preg_replace( '/^www\./', '', (string) wp_parse_url( home_url(), PHP_URL_HOST ) ), '#' );
		$ext    = 'https?://(?!(?:www\.)?' . $host . '[/"\'\s:?\#]|(?:www\.)?' . $host . '$)';
		$open   = '<([a-z][a-z0-9]*)\b[^>]*style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|visibility\s*:\s*hidden|(?:left|top|text-indent)\s*:\s*-\d{3,}|font-size\s*:\s*[01](?:px)?\s*[;"\']|opacity\s*:\s*0\s*[;"\'])[^>]*>';
		$res    = array(
			'#' . $open . '.{0,800}?\b(?:' . $clear . ')\b#is',
			'#<a\b[^>]*href\s*=\s*["\']?' . $ext . '[^>]*>(?:(?!</a>).){0,300}?\b(?:' . $phrase . ')\b#is',
			'#\[url=["\']?' . $ext . '[^\]]*\][^\[]{0,200}\b(?:' . $phrase . ')\b#i',
			'#' . $ext . '[^/\s"\'<>]*(?:' . $domain . ')#i',
		);
		foreach ( $res as $re ) {
			if ( preg_match( $re, $v, $m, PREG_OFFSET_CAPTURE ) ) { return $m[0][1]; }
		}
		// Inside the hidden element itself, not in the visible text after it.
		if ( preg_match( '#\b(?:porn|casinos?)\b#i', $v ) && preg_match_all( '#' . $open . '#i', $v, $all, PREG_OFFSET_CAPTURE ) ) {
			foreach ( $all[0] as $k => $m ) {
				if ( preg_match( '#\b(?:porn|casinos?)\b#i', self::element_text( $v, $m[1] + strlen( $m[0] ), $all[1][ $k ][0] ) ) ) { return $m[1]; }
			}
		}
		return null;
	}

	/** What is inside an element, from just after its opening tag to its own closing tag (at most 20000 characters). */
	private static function element_text( $v, $from, $tag ) {
		if ( in_array( strtolower( $tag ), array( 'img', 'input', 'br', 'hr', 'source', 'link', 'meta', 'embed' ), true ) ) { return ''; }
		$part  = substr( $v, $from, 20000 );
		$depth = 1;
		if ( preg_match_all( '#<(/?)' . $tag . '\b[^>]*>#i', $part, $all, PREG_OFFSET_CAPTURE ) ) {
			foreach ( $all[0] as $k => $m ) {
				$depth += '/' === $all[1][ $k ][0] ? -1 : 1;
				if ( 0 === $depth ) { return substr( $part, 0, $m[1] ); }
			}
		}
		return $part;
	}

	/**
	 * Regex part: not a plain .js file of this same site. Such a file is not "another site", and the file scan
	 * checks it. Not for cache and backup folders, where only PHP files are checked, and not for other addresses.
	 */
	private static function own_script() {
		$hosts = array();
		foreach ( array( home_url(), site_url() ) as $u ) {
			$h = (string) preg_replace( '/^www\./i', '', (string) wp_parse_url( $u, PHP_URL_HOST ) );
			if ( '' !== $h ) { $hosts[ $h ] = preg_quote( $h, '#' ); }
		}
		if ( ! $hosts ) { return ''; }
		$dirs = implode( '|', array_map( function ( $d ) { return preg_quote( $d, '#' ); }, self::code_only_urls() ) );
		return '(?!(?:www\.)?(?:' . implode( '|', $hosts ) . ')(?::\d+)?/(?![^\'" >]*(?:' . $dirs . ')/)(?:[\w.~+-]+/)*[\w.~+-]+\.js(?:\?[\w.=&;%~+-]*)?[\'" >])';
	}

	/**
	 * Is this a saved record of the Novamira AI plugin? It keeps a copy of every request, code included, as plain
	 * text that never runs. The name alone is not enough: the plugin must be active and the record complete.
	 */
	private static function is_ai_record( $v, $table, $col, $r ) {
		global $wpdb;
		if ( ! in_array( 'novamira/novamira.php', (array) get_option( 'active_plugins', array() ), true ) ) { return false; }
		if ( $wpdb->prefix . 'novamira_journal' === $table ) {
			return 'old_value' === $col && is_array( json_decode( $v, true ) );
		}
		if ( $table !== $wpdb->options || ! isset( $r['option_name'], $r['autoload'] ) || ! in_array( $r['autoload'], array( 'off', 'no', 'auto-off' ), true ) ) { return false; }
		if ( preg_match( '/^novamira_confirmation_call_[0-9a-f]{64}$/', $r['option_name'] ) ) {
			$j = json_decode( $v, true );
			return is_array( $j ) && isset( $j['state'], $j['started'], $j['args'] );
		}
		if ( preg_match( '/^novamira_confirmation_request_([0-9a-f]{32})$/', $r['option_name'], $m ) && is_serialized( $v ) ) {
			$j = @unserialize( trim( $v ), array( 'allowed_classes' => false ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- no objects allowed.
			return is_array( $j ) && isset( $j['id'], $j['state'], $j['tool'], $j['arguments'] ) && $m[1] === $j['id'];
		}
		return false;
	}

	/** Position of code that would really run, or null. */
	private static function running_code( $v, $strong ) {
		$js = '#(eval\s*\(\s*(atob|String\.fromCharCode|unescape|base64_decode)|document\.write\s*\(\s*unescape|String\.fromCharCode\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*\d+)#i';
		// Inside a script tag, or in an event handler or javascript: link.
		if ( preg_match_all( '#<script\b[^>]*>(.*?)(?:</script|$)#is', $v, $all, PREG_OFFSET_CAPTURE ) ) {
			foreach ( $all[1] as $s ) {
				if ( preg_match( $js, $s[0], $m, PREG_OFFSET_CAPTURE ) ) { return $s[1] + $m[0][1]; }
			}
		}
		if ( preg_match( '#<[a-z][^>]*\s(?:on\w+|href|src)\s*=\s*(?:["\']?\s*javascript:|["\']?)[^>]{0,2000}?(?:eval\s*\(|fromCharCode\s*\(|atob\s*\()#i', $v, $m, PREG_OFFSET_CAPTURE ) ) { return $m[0][1]; }
		// A script loaded from an unknown site.
		if ( '' !== $strong && preg_match_all( '#<script[^>]+src=#i', $v, $all, PREG_OFFSET_CAPTURE ) ) {
			foreach ( $all[0] as $s ) {
				if ( preg_match( $strong, substr( $v, $s[1], 2000 ), $m, PREG_OFFSET_CAPTURE ) && 0 === $m[0][1] ) { return $s[1]; }
			}
		}
		// PHP code.
		if ( false !== stripos( $v, '<?php' ) || false !== strpos( $v, '<?=' ) ) {
			if ( preg_match( '#\b(eval|assert|create_function|system|exec|shell_exec|passthru|base64_decode|gzinflate|str_rot13)\s*\(#i', $v, $m, PREG_OFFSET_CAPTURE ) ) { return $m[0][1]; }
		}
		// A full payload without a tag. Examples in <pre> and <code> are text and never run.
		$plain = preg_replace_callback( '#<(pre|code)\b.*?</\1>#is', function ( $x ) { return str_repeat( ' ', strlen( $x[0] ) ); }, $v );
		if ( preg_match( '#(fromCharCode\s*\(\s*\d+(\s*,\s*\d+){9,}|(eval|assert)\s*\(\s*(gz\w+\s*\(\s*|str_rot13\s*\(\s*)*(base64_decode|atob)\s*\(\s*\\\\*["\'][A-Za-z0-9+/=]{40,})#i', (string) $plain, $m, PREG_OFFSET_CAPTURE ) ) { return $m[0][1]; }
		return null;
	}

	private static function step_db( $job, $t0 ) {
		global $wpdb;
		$like = array( '%<script%', '%eval(%', '%base64_decode%', '%fromCharCode%', '%viagra%', '%cialis%', '%casino%', '%payday%', '%levitra%', '%kamagra%', '%replica%watch%', '%porn%', '%xxx videos%' );

		// Never let one query run for minutes: MySQL 5.7+ and MariaDB limits, ignored where unsupported.
		$wpdb->suppress_errors( true );
		$wpdb->query( 'SET SESSION max_execution_time = 15000' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( 'SET SESSION max_statement_time = 15' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery

		while ( microtime( true ) - $t0 < 8 && $job['tpos'] < count( $job['tables'] ) ) {
			$table = $job['tables'][ $job['tpos'] ];
			$job['now'] = 'Database table ' . $table;
			if ( ! preg_match( '/^[A-Za-z0-9_$\-]+$/', $table ) ) { self::next_table( $job ); continue; }
			if ( self::is_log_table( $table ) ) {
				$job['skipped'][ $table ] = $table . ' (log or cache table, no content)';
				self::next_table( $job );
				continue;
			}
			if ( empty( $job['meta'] ) ) {
				$cols = $wpdb->get_results( 'DESCRIBE `' . esc_sql( $table ) . '`', ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- table name comes from SHOW TABLES.
				$pk   = '';
				$int  = false;
				$npk  = 0;
				$text = array();
				foreach ( (array) $cols as $c ) {
					if ( 'PRI' === $c['Key'] ) { $npk++; }
					if ( 'PRI' === $c['Key'] && '' === $pk && preg_match( '/^[A-Za-z0-9_$\-]+$/', $c['Field'] ) ) { $pk = $c['Field']; $int = (bool) preg_match( '/int/i', $c['Type'] ); }
					if ( preg_match( '/(text|char|blob)/i', $c['Type'] ) && preg_match( '/^[A-Za-z0-9_$\-]+$/', $c['Field'] ) ) { $text[] = $c['Field']; }
				}
				$int  = $int && 1 === $npk;
				$max  = $int ? (int) $wpdb->get_var( 'SELECT MAX(`' . esc_sql( $pk ) . '`) FROM `' . esc_sql( $table ) . '`' ) : 0; // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
				$rows = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT TABLE_ROWS FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$job['meta'] = array( 'pk' => $pk, 'int' => $int, 'max' => $max, 'rows' => $rows, 'cols' => $text, 'c' => 0, 'from' => -1, 'to' => self::CHUNK, 'off' => 0 );
				if ( ! $text ) { self::next_table( $job ); continue; }
				if ( ! $int && $rows > 200000 ) {
					$job['skipped'][ $table ] = $table . ' (' . number_format_i18n( $rows ) . ' rows without a numeric key, too large to scan safely)';
					self::next_table( $job );
					continue;
				}
			}
			$m   = $job['meta'];
			$col = $m['cols'][ $m['c'] ];
			$where = '(' . implode( ' OR ', array_fill( 0, count( $like ), '`' . esc_sql( $col ) . '` LIKE %s' ) ) . ')';
			$args  = $like;
			if ( $m['int'] ) {
				$where .= ' AND `' . esc_sql( $m['pk'] ) . '` > %d AND `' . esc_sql( $m['pk'] ) . '` <= %d';
				$args[] = (int) $m['from'];
				$args[] = (int) $m['to'];
			}
			$sql  = 'SELECT ' . ( $m['pk'] ? '`' . esc_sql( $m['pk'] ) . '` AS id, ' : '' ) . '`' . esc_sql( $col ) . '` AS v' . ( $table === $wpdb->options ? ', option_name, autoload' : '' ) . ( $table === $wpdb->posts ? ', post_type, post_status' : '' ) . ( $table === $wpdb->postmeta ? ', meta_key' : '' ) . ( $table === $wpdb->comments ? ', comment_approved' : '' ) . ' FROM `' . esc_sql( $table ) . '` WHERE ' . $where . ( $m['pk'] ? ' ORDER BY `' . esc_sql( $m['pk'] ) . '`' : '' ) . ' LIMIT ' . (int) self::PAGE . ( $m['int'] ? '' : ' OFFSET ' . (int) $m['off'] );
			$rows = $wpdb->get_results( $wpdb->prepare( $sql, $args ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- built from DESCRIBE output and placeholders.
			if ( null === $rows || '' !== $wpdb->last_error ) {
				$job['skipped'][ $table ] = $table . ' (the server stopped a slow query, partly checked)';
				self::next_table( $job );
				continue;
			}
			foreach ( (array) $rows as $r ) {
				$job['rows']++;
				if ( $table === $wpdb->options && preg_match( '/^(_transient|_site_transient|fwmss_|elementor_|rank_math|litespeed)/', $r['option_name'] ) ) { continue; }
				if ( $table === $wpdb->posts && in_array( $r['post_type'], array( 'revision', 'customize_changeset', 'oembed_cache' ), true ) ) { continue; }
				$v     = (string) $r['v'];
				$label = $table . ( $table === $wpdb->options ? ' → ' . $r['option_name'] : ( isset( $r['id'] ) ? ' → ' . $col . ' (ID ' . $r['id'] . ( isset( $r['post_type'] ) ? ', ' . $r['post_type'] : '' ) . ')' : ' → ' . $col ) );
				$hit   = self::match_value( $v, $table, $r );
				// Spam comments that WordPress already holds back (spam, trash, waiting for approval) are not on the site. Code in them still counts.
				if ( $hit && self::DB_SPAM === $hit[1] && isset( $r['comment_approved'] ) && '1' !== (string) $r['comment_approved'] ) { continue; }
				if ( $hit && self::is_ai_record( $v, $table, $col, $r ) ) {
					$job['ai_n'] = isset( $job['ai_n'] ) ? (int) $job['ai_n'] + 1 : 1;
					continue;
				}
				if ( $hit ) {
					self::add( $job, $hit[0], $label, $hit[1], $hit[2], 'database', md5( $v ), '', hash( 'sha256', $v ), isset( $r['id'] ) && $table === $wpdb->posts ? (int) $r['id'] : 0 );
				}
			}
			// Next chunk, next column, or next table.
			if ( count( (array) $rows ) >= self::PAGE ) { // More matches left in this part.
				if ( $m['int'] ) {
					$last = end( $rows );
					$job['meta']['from'] = (int) $last['id'];
				} else {
					$job['meta']['off'] += self::PAGE;
				}
			} elseif ( $m['int'] && $m['to'] < $m['max'] ) {
				$job['meta']['from'] = $m['to'];
				$job['meta']['to']   = $m['to'] + self::CHUNK;
			} elseif ( $m['c'] + 1 < count( $m['cols'] ) ) {
				$job['meta']['c']++;
				$job['meta']['from'] = -1;
				$job['meta']['to']   = self::CHUNK;
				$job['meta']['off']  = 0;
			} else {
				self::next_table( $job );
			}
		}
		// WP-Cron may run other plugins' work after this, so put the limits back.
		$wpdb->query( 'SET SESSION max_execution_time = @@GLOBAL.max_execution_time' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( 'SET SESSION max_statement_time = @@GLOBAL.max_statement_time' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->suppress_errors( false );

		if ( $job['tpos'] >= count( $job['tables'] ) ) {
			// Site address and admins.
			foreach ( array( 'siteurl', 'home' ) as $o ) {
				$u = (string) get_option( $o );
				if ( ! preg_match( '#^https?://[^/]+#i', $u ) || false !== stripos( $u, '<' ) ) {
					self::add( $job, 'critical', $wpdb->options . ' → ' . $o, 'Site address looks broken or injected.', $u, 'database' );
				}
			}
			$admins = self::admins();
			foreach ( $admins as $u ) {
				if ( strtotime( $u->user_registered ) > time() - 30 * DAY_IN_SECONDS ) {
					self::add( $job, 'suspicious', $wpdb->users . ' → ' . $u->user_login . ' (ID ' . $u->ID . ')', self::NEW_ADMIN, $u->user_email, 'admin', md5( $u->user_login . '|' . $u->user_email . '|' . $u->user_pass ), '', hash( 'sha256', $u->ID . '|' . $u->user_login . '|' . $u->user_email ) );
				}
			}
			$job['admins'] = count( $admins );
			$job['phase']  = 'done';
		}
		return $job;
	}

	/**
	 * Every administrator, read straight from the database. Malware can hide accounts
	 * from WP_User_Query with filters, so get_users() is not used here.
	 */
	private static function admins() {
		global $wpdb;
		if ( is_multisite() ) {
			$keys = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT meta_key FROM {$wpdb->usermeta} WHERE meta_key LIKE %s AND meta_key LIKE %s", $wpdb->esc_like( $wpdb->base_prefix ) . '%', '%' . $wpdb->esc_like( 'capabilities' ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$keys = array_filter( $keys, function ( $k ) use ( $wpdb ) { return (bool) preg_match( '/^' . preg_quote( $wpdb->base_prefix, '/' ) . '(\d+_)?capabilities$/', $k ); } );
		} else {
			$keys = array( $wpdb->get_blog_prefix() . 'capabilities' );
		}
		$ids = array();
		foreach ( $keys as $key ) {
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = %s AND meta_value LIKE %s", $key, '%administrator%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			foreach ( (array) $rows as $row ) {
				$caps = is_serialized( $row->meta_value ) ? unserialize( trim( $row->meta_value ), array( 'allowed_classes' => false ) ) : array(); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- no objects allowed.
				if ( is_array( $caps ) && ! empty( $caps['administrator'] ) ) { $ids[ (int) $row->user_id ] = true; }
			}
		}
		$supers = is_multisite() ? get_super_admins() : array();
		$out    = array();
		foreach ( array_chunk( array_keys( $ids ), 500 ) as $part ) {
			$out = array_merge( $out, (array) $wpdb->get_results( $wpdb->prepare( "SELECT ID, user_login, user_registered, user_email, user_pass FROM {$wpdb->users} WHERE ID IN (" . implode( ',', array_fill( 0, count( $part ), '%d' ) ) . ')', $part ) ) ); // phpcs:ignore WordPress.DB
		}
		foreach ( $supers as $login ) {
			$u = $wpdb->get_row( $wpdb->prepare( "SELECT ID, user_login, user_registered, user_email, user_pass FROM {$wpdb->users} WHERE user_login = %s", $login ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			if ( $u && ! isset( $ids[ (int) $u->ID ] ) ) { $out[] = $u; }
		}
		return $out;
	}

	private static function next_table( &$job ) {
		$job['tpos']++;
		$job['meta'] = array();
	}

	/** Tables that only hold logs, sessions or cache. Malware is not stored there and they can hold millions of rows. */
	private static function is_log_table( $table ) {
		global $wpdb;
		$t = strtolower( substr( $table, strlen( $wpdb->prefix ) ) );
		return (bool) preg_match( '/^(wf(hits|logins|blockediplog|livetraffichuman|filemods|knownfilelist|status|snipcache|crawlers|issues|pendingissues|trafficrates|reversecache|notifications|filechanges|securityevents|auditevents|ls_)|actionscheduler_logs|woocommerce_sessions|wc_rate_limits|litespeed_|redirection_(logs|404)|wpmailsmtp_debug|wpmailsmtp_tasks_meta|yoast_seo_links|statistics_|ahm_|aiowps_(events|audit_log|logged_in_users)|fwmss_)/', $t );
	}

	/* ---------------------------------------------------------- report */

	private static function finish( $job ) {
		$crit = 0;
		foreach ( $job['findings'] as $f ) { if ( 'critical' === $f['s'] ) { $crit++; } }
		$report = array(
			'time'     => time(),
			'took'     => time() - (int) $job['started'],
			'files'    => (int) $job['total'],
			'core_ok'  => (bool) $job['core_ok'],
			'core_n'   => (int) $job['core_n'],
			'core_bad' => (int) $job['core_bad'],
			'official' => count( $job['official'] ),
			'premium'  => count( $job['premium'] ),
			'tables'   => count( $job['tables'] ),
			'rows'     => (int) $job['rows'],
			'admins'   => isset( $job['admins'] ) ? (int) $job['admins'] : 0,
			'critical' => $crit,
			'total'    => count( $job['findings'] ),
			'findings' => $job['findings'],
			'skipped'  => isset( $job['skipped'] ) ? array_values( (array) $job['skipped'] ) : array(),
			'ai_n'     => isset( $job['ai_n'] ) ? (int) $job['ai_n'] : 0,
			'more'     => (int) $job['more'],
			'own_ok'   => ! empty( $job['own_ok'] ),
			'nocheck'  => (array) $job['nocheck'],
			'nocheck_n' => (array) $job['nocheck_n'],
			'partly'   => (array) $job['partly'],
		);
		$report = self::apply_ignores( $report );
		update_option( self::REPORT, $report, false );
		self::drop_files( $job );
		return $report;
	}

	public static function download() {
		if ( ! self::allowed() ) { wp_die( 'Not allowed.' ); }
		check_admin_referer( 'fwmss_scan_report' );
		$r = self::apply_ignores( get_option( self::REPORT ) );
		if ( ! is_array( $r ) ) { wp_die( 'No report yet.' ); }
		$t  = "FWM Security malware scan report\nSite: " . home_url() . "\nDate: " . wp_date( 'Y-m-d H:i', $r['time'] ) . "\n";
		$t .= sprintf( "Files scanned: %d | Core files checked: %d | Database tables: %d\nResult: %s\n\n", $r['files'], $r['core_n'], $r['tables'], $r['total'] ? $r['total'] . ' issue(s), ' . $r['critical'] . ' critical' : 'No known malware found' );
		foreach ( $r['findings'] as $f ) {
			$t .= strtoupper( $f['s'] ) . ' | ' . $f['w'] . "\n  " . $f['m'] . ( $f['x'] ? "\n  " . $f['x'] : '' ) . "\n\n";
		}
		if ( ! empty( $r['nocheck'] ) ) {
			$t .= 'Files that were not checked: ' . array_sum( (array) $r['nocheck_n'] ) . "\n";
			foreach ( $r['nocheck'] as $f ) { $t .= '  ' . $f['w'] . "\n"; }
			$t .= "\n";
		}
		$t .= "This scanner only reports. It does not change or delete anything.\nNeed a full manual scan and cleanup? https://fixwpmalware.com/services/wordpress-malware-removal/\n";
		nocache_headers();
		header( 'Content-Type: text/plain; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="malware-scan-' . gmdate( 'Y-m-d' ) . '.txt"' );
		echo $t; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- plain text download.
		exit;
	}
}
