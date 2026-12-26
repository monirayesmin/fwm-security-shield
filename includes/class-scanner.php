<?php
/**
 * Malware scanner. Report only: it reads files and the database and never changes anything.
 *
 * 1. WordPress core files are compared with the official checksums from api.wordpress.org.
 * 2. Plugins from wordpress.org are compared with their official checksums.
 * 3. Everything else (premium plugins, themes, uploads, root) is checked with malware patterns.
 * 4. The database is checked for injected scripts, spam and unknown admins.
 * Patterns are built in and can be extended from the plugin's GitHub repository.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class FWMSS_Scanner {

	const JOB     = 'fwmss_scan_job';
	const REPORT  = 'fwmss_scan_report';
	const SIG_URL = 'https://raw.githubusercontent.com/monirayesmin/fwm-security-shield/main/signatures/signatures.json';
	const MAX_FINDINGS = 400;
	const IGNORE  = 'fwmss_scan_ignored';
	const CHUNK   = 5000;

	public static function init() {
		add_action( 'wp_ajax_fwmss_scan_start', array( __CLASS__, 'ajax_start' ) );
		add_action( 'wp_ajax_fwmss_scan_step', array( __CLASS__, 'ajax_step' ) );
		add_action( 'wp_ajax_fwmss_scan_ignore', array( __CLASS__, 'ajax_ignore' ) );
		add_action( 'admin_post_fwmss_scan_report', array( __CLASS__, 'download' ) );
	}

	private static function guard() {
		check_ajax_referer( 'fwmss_ajax', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) || ( is_multisite() && ! is_super_admin() ) ) {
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

	private static function rel( $path ) {
		return ltrim( str_replace( wp_normalize_path( ABSPATH ), '', wp_normalize_path( $path ) ), '/' );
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
			array( 'admin-create', 'Creates hidden admin users', '#wp_create_user\s*\([^;]{0,200};[^;]{0,300}set_role\s*\(\s*[\'"]administrator#i', 'suspicious', 'php' ),
			array( 'js-fromcc', 'Obfuscated JavaScript loader', '#(eval\s*\(\s*String\.fromCharCode|document\.write\s*\(\s*unescape\s*\(|eval\s*\(\s*atob\s*\()#i', 'critical', 'php,js,html' ),
			array( 'fake-captcha', 'Fake Cloudflare captcha malware', '#(navigator\.clipboard\.writeText\s*\([^)]*(powershell|mshta|cmd\s*/c)|verify you are human[^<]{0,200}(win\s*\+\s*r|windows\s*\+\s*r))#i', 'critical', 'php,js,html' ),
			array( 'htaccess-redir', 'Spam redirect in .htaccess', '#RewriteCond\s+%\{HTTP_(REFERER|USER_AGENT)\}[^\n]*(google|bing|yahoo|android|iphone)[^\n]*\n[^\n]*RewriteRule[^\n]*https?://#i', 'critical', 'htaccess' ),
			array( 'htaccess-php', '.htaccess makes images run as PHP', '#(AddHandler|AddType|SetHandler)[^\n]*(php|x-httpd)[^\n]*(\.jpg|\.png|\.gif|\.ico|\.txt)#i', 'critical', 'htaccess' ),
		);
		$remote = get_transient( 'fwmss_remote_sigs' );
		if ( false === $remote ) {
			$remote = array();
			$r      = wp_remote_get( self::SIG_URL, array( 'timeout' => 8 ) );
			if ( ! is_wp_error( $r ) && 200 === wp_remote_retrieve_response_code( $r ) ) {
				$j = json_decode( wp_remote_retrieve_body( $r ), true );
				if ( is_array( $j ) && isset( $j['signatures'] ) && is_array( $j['signatures'] ) ) {
					foreach ( $j['signatures'] as $s ) {
						if ( ! isset( $s['id'], $s['name'], $s['re'] ) ) { continue; }
						if ( false === @preg_match( $s['re'], '' ) ) { continue; } // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- skip broken patterns.
						$remote[] = array( (string) $s['id'], (string) $s['name'], (string) $s['re'], 'suspicious' === ( $s['sev'] ?? '' ) ? 'suspicious' : 'critical', (string) ( $s['ext'] ?? 'php' ) );
					}
				}
			}
			set_transient( 'fwmss_remote_sigs', $remote, DAY_IN_SECONDS );
		}
		return array_merge( $sig, $remote );
	}

	/* ---------------------------------------------------------- checksums */

	private static function core_sums() {
		global $wp_version, $wp_local_package;
		$locale = isset( $wp_local_package ) ? $wp_local_package : 'en_US';
		foreach ( array_unique( array( $locale, 'en_US' ) ) as $loc ) {
			$r = wp_remote_get( 'https://api.wordpress.org/core/checksums/1.0/?' . http_build_query( array( 'version' => $wp_version, 'locale' => $loc ) ), array( 'timeout' => 20 ) );
			if ( is_wp_error( $r ) ) { continue; }
			$j = json_decode( wp_remote_retrieve_body( $r ), true );
			if ( ! empty( $j['checksums'] ) && is_array( $j['checksums'] ) ) {
				return isset( $j['checksums'][ $wp_version ] ) ? $j['checksums'][ $wp_version ] : $j['checksums'];
			}
		}
		return array();
	}

	/** Official md5 sums of wordpress.org plugins, keyed by "plugins/slug/file". */
	private static function plugin_sums() {
		if ( ! function_exists( 'get_plugins' ) ) { require_once ABSPATH . 'wp-admin/includes/plugin.php'; }
		$out = array( 'sums' => array(), 'official' => array(), 'premium' => array() );
		foreach ( get_plugins() as $file => $p ) {
			$slug = dirname( $file );
			if ( '.' === $slug || empty( $p['Version'] ) || 'fwm-security-shield' === $slug ) { continue; }
			$r = wp_remote_get( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $p['Version'] ) . '.json', array( 'timeout' => 15 ) );
			$j = ( ! is_wp_error( $r ) && 200 === wp_remote_retrieve_response_code( $r ) ) ? json_decode( wp_remote_retrieve_body( $r ), true ) : null;
			if ( empty( $j['files'] ) ) { $out['premium'][] = $slug; continue; }
			$out['official'][] = $slug;
			foreach ( $j['files'] as $f => $h ) {
				$md5 = is_array( $h['md5'] ) ? $h['md5'] : array( $h['md5'] );
				$out['sums'][ 'wp-content/plugins/' . $slug . '/' . $f ] = $md5;
			}
		}
		return $out;
	}

	/* ---------------------------------------------------------- start */

	public static function ajax_start() {
		self::guard();
		@set_time_limit( 120 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$dir  = self::dir();
		foreach ( (array) glob( $dir . '*.{txt,json}', GLOB_BRACE ) as $old ) { wp_delete_file( $old ); }
		$key  = wp_generate_password( 24, false );
		$list = $dir . 'files-' . $key . '.txt';
		$fh   = fopen( $list, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		$n    = 0;
		$skip = array( 'wp-content/cache', 'wp-content/litespeed', 'wp-content/upgrade', 'wp-content/ai1wm-backups', 'wp-content/updraft', 'wp-content/backups-dup-lite', 'wp-content/uploads/fwmss-scan', 'wp-content/uploads/fwmss-geo', 'node_modules', '.git' );
		$it   = new RecursiveIteratorIterator(
			new RecursiveCallbackFilterIterator(
				new RecursiveDirectoryIterator( ABSPATH, FilesystemIterator::SKIP_DOTS ),
				function ( $f ) use ( $skip ) {
					$r = self::rel( $f->getPathname() );
					foreach ( $skip as $s ) { if ( $r === $s || 0 === strpos( $r, $s . '/' ) ) { return false; } }
					return ! $f->isLink();
				}
			),
			RecursiveIteratorIterator::LEAVES_ONLY,
			RecursiveIteratorIterator::CATCH_GET_CHILD
		);
		foreach ( $it as $f ) {
			if ( ! $f->isFile() ) { continue; }
			fwrite( $fh, self::rel( $f->getPathname() ) . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
			$n++;
		}
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose

		$core = self::core_sums();
		$plug = self::plugin_sums();
		file_put_contents( $dir . 'sums-' . $key . '.json', wp_json_encode( array( 'core' => $core, 'plugins' => $plug['sums'] ) ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents

		global $wpdb;
		$tables = $wpdb->get_col( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $wpdb->prefix ) . '%' ) );
		$job = array(
			'started'  => time(),
			'key'      => $key,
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
		);
		update_option( self::JOB, $job, false );
		wp_send_json_success( array( 'total' => $n, 'tables' => count( $tables ), 'core' => ! empty( $core ), 'official' => count( $plug['official'] ), 'premium' => count( $plug['premium'] ) ) );
	}

	/* ---------------------------------------------------------- step */

	public static function ajax_step() {
		self::guard();
		$job = get_option( self::JOB );
		if ( ! is_array( $job ) ) { wp_send_json_error( array( 'message' => 'No scan running. Start a new scan.' ) ); }
		$t0 = microtime( true );
		if ( 'files' === $job['phase'] ) {
			$job = self::step_files( $job, $t0 );
		} elseif ( 'db' === $job['phase'] ) {
			$job = self::step_db( $job, $t0 );
		}
		$done = 'done' === $job['phase'];
		if ( $done ) {
			$report = self::finish( $job );
			delete_option( self::JOB );
			wp_send_json_success( array( 'done' => true, 'report' => $report ) );
		}
		update_option( self::JOB, $job, false );
		$pct = 'files' === $job['phase'] ? ( $job['total'] ? $job['pos'] / $job['total'] * 85 : 85 ) : 85 + ( count( $job['tables'] ) ? $job['tpos'] / count( $job['tables'] ) * 15 : 15 );
		wp_send_json_success( array(
			'done'   => false,
			'phase'  => $job['phase'],
			'pct'    => round( $pct, 1 ),
			'pos'    => $job['pos'],
			'total'  => $job['total'],
			'now'    => isset( $job['now'] ) ? $job['now'] : '',
			'issues' => count( $job['findings'] ),
		) );
	}

	private static function add( &$job, $sev, $where, $what, $snip = '', $layer = '', $hash = null ) {
		if ( count( $job['findings'] ) >= self::MAX_FINDINGS ) { return; }
		if ( null === $hash ) {
			$abs  = ABSPATH . $where;
			$hash = ( 'database' !== $layer && is_file( $abs ) ) ? (string) md5_file( $abs ) : md5( (string) $snip );
		}
		$job['findings'][] = array( 's' => $sev, 'w' => $where, 'm' => $what, 'x' => mb_substr( (string) $snip, 0, 160 ), 'l' => $layer, 'k' => md5( $where . '|' . $what ), 'h' => $hash );
	}

	/* ---------------------------------------------------------- ignore */

	/** Splits findings into active and ignored. "Until it changes" ignores fall back to active when the content hash differs. */
	public static function apply_ignores( $report ) {
		if ( ! is_array( $report ) || empty( $report['findings'] ) && empty( $report['ignored'] ) ) { return $report; }
		$all  = array_merge( isset( $report['findings'] ) ? (array) $report['findings'] : array(), isset( $report['ignored'] ) ? (array) $report['ignored'] : array() );
		$ign  = (array) get_option( self::IGNORE, array() );
		$act  = array();
		$skip = array();
		foreach ( $all as $f ) {
			$k = isset( $f['k'] ) ? $f['k'] : md5( $f['w'] . '|' . $f['m'] );
			$f['k'] = $k;
			unset( $f['ig'] );
			if ( isset( $ign[ $k ] ) && ( 'always' === $ign[ $k ]['mode'] || ( isset( $f['h'] ) && $ign[ $k ]['h'] === $f['h'] ) ) ) {
				$f['ig'] = array( 'mode' => $ign[ $k ]['mode'], 'by' => $ign[ $k ]['by'], 't' => (int) $ign[ $k ]['t'] );
				$skip[]  = $f;
			} else {
				$act[] = $f;
			}
		}
		$crit = 0;
		foreach ( $act as $f ) { if ( 'critical' === $f['s'] ) { $crit++; } }
		$report['findings'] = $act;
		$report['ignored']  = $skip;
		$report['total']    = count( $act );
		$report['critical'] = $crit;
		return $report;
	}

	public static function ajax_ignore() {
		self::guard();
		$k    = isset( $_POST['k'] ) ? preg_replace( '/[^a-f0-9]/', '', (string) wp_unslash( $_POST['k'] ) ) : '';
		$mode = isset( $_POST['mode'] ) ? sanitize_key( wp_unslash( $_POST['mode'] ) ) : '';
		$r    = get_option( self::REPORT );
		if ( 32 !== strlen( $k ) || ! is_array( $r ) || ! in_array( $mode, array( 'change', 'always', 'restore' ), true ) ) {
			wp_send_json_error( array( 'message' => 'Bad request.' ), 400 );
		}
		$ign = (array) get_option( self::IGNORE, array() );
		if ( 'restore' === $mode ) {
			unset( $ign[ $k ] );
		} else {
			$hash = '';
			foreach ( array_merge( (array) $r['findings'], isset( $r['ignored'] ) ? (array) $r['ignored'] : array() ) as $f ) {
				if ( isset( $f['k'] ) && $f['k'] === $k ) { $hash = isset( $f['h'] ) ? (string) $f['h'] : ''; break; }
			}
			if ( '' === $hash ) { wp_send_json_error( array( 'message' => 'This result is not in the last report.' ), 404 ); }
			$u = wp_get_current_user();
			$ign[ $k ] = array( 'mode' => $mode, 'h' => $hash, 'by' => $u->display_name ? $u->display_name : $u->user_login, 't' => time() );
		}
		if ( count( $ign ) > 1000 ) { $ign = array_slice( $ign, -1000, null, true ); }
		update_option( self::IGNORE, $ign, false );
		$r = self::apply_ignores( $r );
		update_option( self::REPORT, $r, false );
		wp_send_json_success( array( 'report' => $r ) );
	}

	private static function snippet( $content, $re ) {
		if ( preg_match( $re, $content, $m, PREG_OFFSET_CAPTURE ) ) {
			$line = substr_count( substr( $content, 0, $m[0][1] ), "\n" ) + 1;
			return 'line ' . $line . ': ' . trim( preg_replace( '/\s+/', ' ', substr( $content, max( 0, $m[0][1] - 20 ), 140 ) ) );
		}
		return '';
	}

	private static function step_files( $job, $t0 ) {
		$dir  = self::dir();
		$key  = preg_replace( '/[^A-Za-z0-9]/', '', (string) $job['key'] );
		$sums = json_decode( (string) file_get_contents( $dir . 'sums-' . $key . '.json' ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$core = isset( $sums['core'] ) ? $sums['core'] : array();
		$plug = isset( $sums['plugins'] ) ? $sums['plugins'] : array();
		$sigs = self::signatures();
		$fh   = fopen( $dir . 'files-' . $key . '.txt', 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		fseek( $fh, $job['offset'] );
		$official = array_flip( $job['official'] );
		while ( microtime( true ) - $t0 < 8 && false !== ( $line = fgets( $fh ) ) ) {
			$rel = rtrim( $line, "\n" );
			$job['pos']++;
			if ( 0 === strpos( $rel, 'wp-content/plugins/fwm-security-shield/' ) ) { continue; }
			$job['now'] = $rel;
			$abs = ABSPATH . $rel;
			if ( ! is_readable( $abs ) ) { continue; }
			$ext   = strtolower( pathinfo( $rel, PATHINFO_EXTENSION ) );
			$base  = strtolower( basename( $rel ) );
			$isphp = in_array( $ext, array( 'php', 'phtml', 'php5', 'php7', 'phar', 'inc' ), true );
			$in_core = 0 === strpos( $rel, 'wp-admin/' ) || 0 === strpos( $rel, 'wp-includes/' ) || ( false === strpos( $rel, '/' ) && 0 === strpos( $base, 'wp-' ) );

			// 1. Core checksums.
			// Bundled themes and plugins (Twenty Twenty-Five, Akismet...) update on their own, so their files are
			// pattern-scanned below instead of being compared with the copy that shipped with WordPress.
			if ( $job['core_ok'] && isset( $core[ $rel ] ) && 0 !== strpos( $rel, 'wp-content/' ) ) {
				$job['core_n']++;
				if ( md5_file( $abs ) !== $core[ $rel ] && ( $isphp || in_array( $ext, array( 'js', 'html', 'htm' ), true ) ) ) {
					$job['core_bad']++;
					self::add( $job, 'critical', $rel, 'WordPress core file was changed. It does not match the official copy.', '', 'core' );
				}
				continue;
			}
			if ( $job['core_ok'] && $in_core && $isphp && 'wp-config.php' !== $rel ) {
				self::add( $job, 'critical', $rel, 'Unknown PHP file inside WordPress core. Core folders should only hold official files.', '', 'core' );
				continue;
			}

			// 2. wordpress.org plugin checksums.
			if ( preg_match( '#^wp-content/plugins/([^/]+)/#', $rel, $pm ) && isset( $official[ $pm[1] ] ) ) {
				if ( isset( $plug[ $rel ] ) ) {
					if ( ( $isphp || 'js' === $ext ) && ! in_array( md5_file( $abs ), (array) $plug[ $rel ], true ) ) {
						self::add( $job, 'critical', $rel, 'Plugin file was changed. It does not match the official copy on wordpress.org.', '', 'plugin' );
					}
					continue;
				}
				if ( $isphp ) {
					$hit = self::match_file( $abs, $ext, $sigs );
					if ( ! $hit && self::is_guard_file( $abs, $base ) ) { continue; }
					self::add( $job, $hit ? 'critical' : 'suspicious', $rel, $hit ? 'Extra PHP file in a wordpress.org plugin with malware code: ' . $hit[1] : 'Extra PHP file that is not part of this wordpress.org plugin.', $hit ? $hit[2] : '', 'plugin' );
				}
				continue;
			}

			// 3. Uploads: PHP should never be here.
			if ( 0 === strpos( $rel, 'wp-content/uploads/' ) && $isphp ) {
				$hit = self::match_file( $abs, $ext, $sigs );
				if ( ! $hit && self::is_guard_file( $abs, $base ) ) { continue; }
				self::add( $job, $hit ? 'critical' : 'suspicious', $rel, $hit ? 'PHP file in the uploads folder with malware code: ' . $hit[1] : 'PHP file inside the uploads folder. Uploads should only hold media.', $hit ? $hit[2] : '', 'uploads' );
				continue;
			}

			// 4. Pattern scan for everything else.
			$type = $isphp ? 'php' : ( '.htaccess' === $base ? 'htaccess' : ( in_array( $ext, array( 'js', 'html', 'htm' ), true ) ? ( 'js' === $ext ? 'js' : 'html' ) : '' ) );
			if ( in_array( $ext, array( 'ico', 'png', 'jpg', 'gif', 'txt' ), true ) && filesize( $abs ) < 300000 ) {
				$head = (string) file_get_contents( $abs, false, null, 0, 4096 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
				if ( false !== stripos( $head, '<?php' ) ) {
					self::add( $job, 'critical', $rel, 'PHP code hidden in a .' . $ext . ' file.', '', 'pattern' );
				}
				continue;
			}
			if ( '' === $type ) { continue; }
			$hit = self::match_file( $abs, $type, $sigs );
			if ( $hit ) {
				self::add( $job, $hit[0], $rel, $hit[1], $hit[2], 'pattern' );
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

		/** Returns array( severity, name, snippet ) for the strongest match, or null. */
	private static function match_file( $abs, $type, $sigs ) {
		if ( filesize( $abs ) > 3 * MB_IN_BYTES ) { return null; }
		$c = (string) file_get_contents( $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( '' === $c ) { return null; }
		$best = null;
		foreach ( $sigs as $s ) {
			if ( ! in_array( $type, explode( ',', $s[4] ), true ) ) { continue; }
			if ( @preg_match( $s[2], $c ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- very large files can hit the backtrack limit.
				$hit = array( $s[3], $s[1], self::snippet( $c, $s[2] ) );
				if ( 'critical' === $s[3] ) { return $hit; }
				$best = $best ? $best : $hit;
			}
		}
		return $best;
	}

	/* ---------------------------------------------------------- database */

	private static function step_db( $job, $t0 ) {
		global $wpdb;
		$strong = '#(eval\s*\(\s*(atob|String\.fromCharCode|unescape|base64_decode)|document\.write\s*\(\s*unescape|String\.fromCharCode\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*\d+|base64_decode\s*\(|<script[^>]+src=[\'"]?https?://(?![^\'" >]*(google|gstatic|googletagmanager|facebook|cloudflare|jsdelivr|jquery|wp\.com|youtube|vimeo|hotjar|clarity\.ms|elementor|stripe|paypal|recaptcha)))#i';
		$spam   = '#\b(viagra|cialis|levitra|kamagra|casino online|online casino|payday loans?|replica watches|porn|xxx videos)\b#i';
		$like   = array( '%<script%', '%eval(%', '%base64_decode%', '%fromCharCode%', '%viagra%', '%cialis%', '%casino%', '%payday%' );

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
				$job['meta'] = array( 'pk' => $pk, 'int' => $int, 'max' => $max, 'rows' => $rows, 'cols' => $text, 'c' => 0, 'from' => 0 );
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
				$args[] = (int) $m['from'] + self::CHUNK;
			}
			$sql  = 'SELECT ' . ( $m['pk'] ? '`' . esc_sql( $m['pk'] ) . '` AS id, ' : '' ) . '`' . esc_sql( $col ) . '` AS v' . ( $table === $wpdb->options ? ', option_name' : '' ) . ( $table === $wpdb->posts ? ', post_type, post_status' : '' ) . ' FROM `' . esc_sql( $table ) . '` WHERE ' . $where . ' LIMIT 200';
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
				if ( preg_match( $strong, $v ) ) {
					self::add( $job, 'critical', $label, 'Injected script or code in the database.', self::snippet( $v, $strong ), 'database', md5( $v ) );
				} elseif ( preg_match( $spam, $v ) && ! ( $table === $wpdb->options ) ) {
					self::add( $job, 'suspicious', $label, 'Spam keywords found (pharma, casino or similar).', self::snippet( $v, $spam ), 'database', md5( $v ) );
				}
			}
			// Next chunk, next column, or next table.
			if ( $m['int'] && $m['from'] + self::CHUNK < $m['max'] ) {
				$job['meta']['from'] += self::CHUNK;
			} elseif ( $m['c'] + 1 < count( $m['cols'] ) ) {
				$job['meta']['c']++;
				$job['meta']['from'] = 0;
			} else {
				self::next_table( $job );
			}
		}
		$wpdb->suppress_errors( false );

		if ( $job['tpos'] >= count( $job['tables'] ) ) {
			// Site address and admins.
			foreach ( array( 'siteurl', 'home' ) as $o ) {
				$u = (string) get_option( $o );
				if ( ! preg_match( '#^https?://[^/]+#i', $u ) || false !== stripos( $u, '<' ) ) {
					self::add( $job, 'critical', $wpdb->options . ' → ' . $o, 'Site address looks broken or injected.', $u, 'database' );
				}
			}
			foreach ( get_users( array( 'role' => 'administrator', 'fields' => array( 'ID', 'user_login', 'user_registered', 'user_email', 'user_pass' ) ) ) as $u ) {
				if ( strtotime( $u->user_registered ) > time() - 30 * DAY_IN_SECONDS ) {
					self::add( $job, 'suspicious', $wpdb->users . ' → ' . $u->user_login . ' (ID ' . $u->ID . ')', 'Administrator account created in the last 30 days. Make sure you know this account.', $u->user_email, 'database', md5( $u->user_login . '|' . $u->user_email . '|' . $u->user_pass ) );
				}
			}
			$job['admins'] = count( get_users( array( 'role' => 'administrator', 'fields' => 'ID' ) ) );
			$job['phase']  = 'done';
		}
		return $job;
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
		);
		$report = self::apply_ignores( $report );
		update_option( self::REPORT, $report, false );
		$d = self::dir();
		$key = preg_replace( '/[^A-Za-z0-9]/', '', (string) $job['key'] );
		wp_delete_file( $d . 'files-' . $key . '.txt' );
		wp_delete_file( $d . 'sums-' . $key . '.json' );
		return $report;
	}

	public static function download() {
		if ( ! current_user_can( 'manage_options' ) ) { wp_die( 'Not allowed.' ); }
		check_admin_referer( 'fwmss_scan_report' );
		$r = self::apply_ignores( get_option( self::REPORT ) );
		if ( ! is_array( $r ) ) { wp_die( 'No report yet.' ); }
		$t  = "FWM Security malware scan report\nSite: " . home_url() . "\nDate: " . wp_date( 'Y-m-d H:i', $r['time'] ) . "\n";
		$t .= sprintf( "Files scanned: %d | Core files checked: %d | Database tables: %d\nResult: %s\n\n", $r['files'], $r['core_n'], $r['tables'], $r['total'] ? $r['total'] . ' issue(s), ' . $r['critical'] . ' critical' : 'No known malware found' ) . ( ! empty( $r['ignored'] ) ? "Ignored results: " . count( $r['ignored'] ) . "\n" : '' );
		foreach ( $r['findings'] as $f ) {
			$t .= strtoupper( $f['s'] ) . ' | ' . $f['w'] . "\n  " . $f['m'] . ( $f['x'] ? "\n  " . $f['x'] : '' ) . "\n\n";
		}
		$t .= "This scanner only reports. It does not change or delete anything.\nNeed a full manual scan and cleanup? https://fixwpmalware.com/services/wordpress-malware-removal/\n";
		nocache_headers();
		header( 'Content-Type: text/plain; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="malware-scan-' . gmdate( 'Y-m-d' ) . '.txt"' );
		echo $t; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- plain text download.
		exit;
	}
}
