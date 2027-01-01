<?php
/**
 * Client build only: updates from GitHub Releases.
 *
 * Uses WordPress's own "Update URI" support (WordPress 5.8+). The release workflow
 * adds "Update URI: https://github.com/OWNER/REPO" to the plugin header of the client
 * build, and WordPress then asks this file for updates instead of WordPress.org.
 * Not included in the WordPress.org version.
 *
 * @package FWM_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Data files (no program code) that only the client build loads from the public repository.
define( 'FWMSS_SIG_URL', 'https://raw.githubusercontent.com/monirayesmin/fwm-security-shield/main/signatures/signatures.json' );
define( 'FWMSS_GEO_URL', 'https://raw.githubusercontent.com/monirayesmin/fwm-security-shield/main/geo/' );
define( 'FWMSS_OWN_URL', 'https://github.com/monirayesmin/fwm-security-shield/releases/download/v%s/fwm-security-shield-checksums.json' );

/**
 * GitHub release updater.
 */
class FWMSS_GitHub_Updater {

	const INFO  = 'fwm-security-shield.json';
	const CACHE = 'fwmss_gh_release';

	/**
	 * Hooks.
	 */
	public static function init() {
		if ( '' === self::repo() ) {
			return; // No Update URI in this build.
		}
		add_filter( 'update_plugins_github.com', array( __CLASS__, 'check' ), 10, 3 );
		add_filter( 'plugins_api', array( __CLASS__, 'details' ), 20, 3 );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'flush' ), 10, 0 );
		add_action( 'delete_site_transient_update_plugins', array( __CLASS__, 'flush' ) );
		// Dashboard > Updates (and its "Check again" button) always asks GitHub fresh.
		add_action( 'load-update-core.php', array( __CLASS__, 'flush' ), 1 );
	}

	/**
	 * "OWNER/REPO" from the Update URI header, or empty.
	 *
	 * @return string
	 */
	public static function repo() {
		static $repo = null;
		if ( null === $repo ) {
			$data = get_file_data( FWMSS_FILE, array( 'uri' => 'Update URI' ) );
			$repo = preg_match( '#^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/?$#', trim( (string) $data['uri'] ), $m ) ? $m[1] : '';
		}
		return $repo;
	}

	/**
	 * Latest release info (cached for 6 hours, 1 hour after an error).
	 *
	 * Reads fwm-security-shield.json from the latest release's downloads. Release
	 * downloads are not rate limited like the GitHub API, so many sites on one
	 * shared server IP can check for updates without problems.
	 *
	 * @return array|null
	 */
	public static function release() {
		$cached = get_site_transient( self::CACHE );
		if ( is_array( $cached ) ) {
			return empty( $cached['version'] ) ? null : $cached;
		}
		$r   = wp_remote_get(
			'https://github.com/' . self::repo() . '/releases/latest/download/' . self::INFO,
			array(
				'timeout'     => 10,
				'redirection' => 5,
				'user-agent'  => 'FWM-Security/' . FWMSS_VER, // Without the site address.
			)
		);
		$out = array();
		if ( ! is_wp_error( $r ) && 200 === (int) wp_remote_retrieve_response_code( $r ) ) {
			$j    = json_decode( wp_remote_retrieve_body( $r ), true );
			$host = 'https://github.com/' . self::repo() . '/';
			if ( is_array( $j ) && ! empty( $j['version'] ) && ! empty( $j['package'] ) && 0 === strpos( (string) $j['package'], $host ) ) {
				$out = array(
					'version' => preg_replace( '/[^0-9A-Za-z.\-]/', '', ltrim( (string) $j['version'], 'vV' ) ),
					'package' => esc_url_raw( (string) $j['package'] ),
					'url'     => isset( $j['url'] ) ? esc_url_raw( (string) $j['url'] ) : $host,
					'notes'   => isset( $j['notes'] ) && is_string( $j['notes'] ) ? sanitize_textarea_field( $j['notes'] ) : '',
					'date'    => isset( $j['date'] ) && is_string( $j['date'] ) ? preg_replace( '/[^0-9TZ:+.\- ]/', '', $j['date'] ) : '',
				);
			}
		}
		set_site_transient( self::CACHE, $out, $out ? 6 * HOUR_IN_SECONDS : HOUR_IN_SECONDS );
		return $out ? $out : null;
	}

	/**
	 * Answer WordPress's update check for this plugin.
	 *
	 * @param array|false $update Update data.
	 * @param array       $data   Plugin header data.
	 * @param string      $file   Plugin file.
	 * @return array|false
	 */
	public static function check( $update, $data, $file ) {
		if ( plugin_basename( FWMSS_FILE ) !== $file ) {
			return $update;
		}
		$rel = self::release();
		if ( ! $rel ) {
			return $update;
		}
		return array(
			'id'           => 'github.com/' . self::repo(),
			'slug'         => 'fwm-security-shield',
			'plugin'       => $file,
			'version'      => $rel['version'],
			'new_version'  => $rel['version'],
			'url'          => $rel['url'],
			'package'      => $rel['package'],
			'requires_php' => '7.4',
			'icons'        => array( '1x' => FWMSS_URL . 'assets/logo-128.png', '2x' => FWMSS_URL . 'assets/logo-256.png' ),
		);
	}

	/**
	 * Extra malware patterns from the public repository, loaded once a day. Every value is checked before it is saved.
	 *
	 * @return array[] Same form as FWMSS_Scanner::signatures().
	 */
	public static function signatures() {
		$list = get_transient( 'fwmss_remote_sigs' );
		if ( is_array( $list ) ) {
			return $list;
		}
		$list = array();
		$r    = wp_remote_get( FWMSS_SIG_URL, array( 'timeout' => 8, 'user-agent' => 'FWM-Security/' . FWMSS_VER ) );
		$j    = ! is_wp_error( $r ) && 200 === (int) wp_remote_retrieve_response_code( $r ) ? json_decode( wp_remote_retrieve_body( $r ), true ) : null;
		foreach ( isset( $j['signatures'] ) && is_array( $j['signatures'] ) ? $j['signatures'] : array() as $s ) {
			if ( ! isset( $s['id'], $s['name'], $s['re'] ) || ! is_string( $s['id'] ) || ! is_string( $s['name'] ) || ! is_string( $s['re'] ) ) {
				continue;
			}
			$id   = sanitize_key( $s['id'] );
			$name = sanitize_text_field( $s['name'] );
			$ext  = array_intersect( explode( ',', isset( $s['ext'] ) && is_string( $s['ext'] ) ? $s['ext'] : 'php' ), array( 'php', 'js', 'html', 'htaccess' ) );
			// A pattern between # signs, at most 2000 characters, that PHP can use.
			if ( '' === $id || '' === $name || ! $ext || strlen( $s['re'] ) > 2000 || ! preg_match( '/^#[^\x00-\x1f]+#[imsux]*$/D', $s['re'] ) || false === @preg_match( $s['re'], '' ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- skip broken patterns.
				continue;
			}
			$list[] = array( $id, $name, $s['re'], isset( $s['sev'] ) && 'suspicious' === $s['sev'] ? 'suspicious' : 'critical', implode( ',', $ext ) );
		}
		set_transient( 'fwmss_remote_sigs', $list, DAY_IN_SECONDS );
		return $list;
	}

	/**
	 * "View details" popup on the Plugins screen, made from this plugin's readme.txt.
	 *
	 * @param false|object|array $result Result.
	 * @param string             $action API action.
	 * @param object             $args   Arguments.
	 * @return false|object|array
	 */
	public static function details( $result, $action, $args ) {
		if ( 'plugin_information' !== $action || ! isset( $args->slug ) || 'fwm-security-shield' !== $args->slug ) {
			return $result;
		}
		$rel    = self::release();
		$readme = is_readable( FWMSS_DIR . 'readme.txt' ) ? (string) file_get_contents( FWMSS_DIR . 'readme.txt' ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$parts  = array();
		if ( preg_match_all( '/^== (.+?) ==\s*\n(.*?)(?=^== |\z)/ms', str_replace( "\r", '', $readme ), $all, PREG_SET_ORDER ) ) {
			foreach ( $all as $m ) {
				$parts[ $m[1] ] = trim( $m[2] );
			}
		}
		$head = get_file_data( FWMSS_DIR . 'readme.txt', array( 'requires' => 'Requires at least', 'tested' => 'Tested up to', 'php' => 'Requires PHP' ) );
		$pic  = 'https://raw.githubusercontent.com/' . self::repo() . '/v' . rawurlencode( FWMSS_VER ) . '/.wordpress-org/';

		$sections = array();
		foreach ( array( 'description' => 'Description', 'installation' => 'Installation', 'faq' => 'Frequently Asked Questions' ) as $key => $title ) {
			if ( ! empty( $parts[ $title ] ) ) {
				$sections[ $key ] = self::to_html( $parts[ $title ] );
			}
		}
		if ( ! empty( $parts['Screenshots'] ) && preg_match_all( '/^(\d+)\. (.+)$/m', $parts['Screenshots'], $all, PREG_SET_ORDER ) ) {
			$li = '';
			foreach ( $all as $m ) {
				$src = $pic . 'screenshot-' . (int) $m[1] . '.png';
				$li .= '<li><a href="' . esc_url( $src ) . '"><img src="' . esc_url( $src ) . '" alt="' . esc_attr( $m[2] ) . '"></a><p>' . esc_html( $m[2] ) . '</p></li>';
			}
			$sections['screenshots'] = '<ol>' . $li . '</ol>';
		}
		$log = '';
		if ( $rel && version_compare( $rel['version'], FWMSS_VER, '>' ) ) {
			// Not installed yet, so this plugin's own readme does not have it.
			$log = '= ' . $rel['version'] . " =\n" . ( '' !== trim( $rel['notes'] ) ? $rel['notes'] : 'New version.' ) . "\n\n";
		}
		$sections['changelog'] = self::to_html( $log . ( isset( $parts['Changelog'] ) ? $parts['Changelog'] : '' ) );

		return (object) array(
			'name'          => 'FWM Security – Malware Scanner, Login Protection & 2FA',
			'slug'          => 'fwm-security-shield',
			'version'       => $rel ? $rel['version'] : FWMSS_VER,
			'author'        => '<a href="https://fixwpmalware.com/fwm-security/">Fix WP Malware</a>',
			'homepage'      => 'https://fixwpmalware.com/fwm-security/',
			'download_link' => $rel ? $rel['package'] : '',
			'last_updated'  => $rel ? $rel['date'] : '',
			'requires'      => $head['requires'],
			'tested'        => $head['tested'],
			'requires_php'  => $head['php'],
			'banners'       => array( 'low' => $pic . 'banner-772x250.png', 'high' => $pic . 'banner-1544x500.png' ),
			'sections'      => $sections,
		);
	}

	/**
	 * The small part of the readme format that this plugin uses: headings, lists, code and links.
	 *
	 * @param string $text Readme text.
	 * @return string HTML.
	 */
	private static function to_html( $text ) {
		$out  = '';
		$list = '';
		foreach ( explode( "\n", $text ) as $line ) {
			$line = trim( $line );
			$kind = 0 === strpos( $line, '* ' ) || 0 === strpos( $line, '- ' ) ? 'ul' : ( preg_match( '/^\d+\. /', $line ) ? 'ol' : '' );
			if ( '' !== $list && $kind !== $list ) {
				$out .= '</' . $list . '>';
				$list = '';
			}
			if ( '' === $line ) {
				continue;
			}
			$is_head = preg_match( '/^= (.+) =$/', $line, $m );
			$html    = esc_html( $is_head ? $m[1] : ( '' !== $kind ? preg_replace( '/^(\* |- |\d+\. )/', '', $line ) : $line ) );
			$html    = preg_replace( '/`([^`]+)`/', '<code>$1</code>', $html );
			$html    = make_clickable( $html );
			if ( '' !== $kind ) {
				$out .= ( $kind !== $list ? '<' . $kind . '>' : '' ) . '<li>' . $html . '</li>';
				$list = $kind;
			} else {
				$out .= $is_head ? '<h4>' . $html . '</h4>' : '<p>' . $html . '</p>';
			}
		}
		return $out . ( '' !== $list ? '</' . $list . '>' : '' );
	}

	/**
	 * Forget the cached release (after an update or a manual "Check again").
	 */
	public static function flush() {
		delete_site_transient( self::CACHE );
	}
}

FWMSS_GitHub_Updater::init();
