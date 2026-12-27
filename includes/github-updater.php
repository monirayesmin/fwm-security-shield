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
					'notes'   => isset( $j['notes'] ) ? (string) $j['notes'] : '',
					'date'    => isset( $j['date'] ) ? (string) $j['date'] : '',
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
	 * "View details" popup on the Plugins screen.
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
		$rel = self::release();
		if ( ! $rel ) {
			return $result;
		}
		return (object) array(
			'name'          => 'FWM Security – Malware Scanner, Login Protection & 2FA',
			'slug'          => 'fwm-security-shield',
			'version'       => $rel['version'],
			'author'        => '<a href="https://fixwpmalware.com/fwm-security/">Fix WP Malware</a>',
			'homepage'      => 'https://fixwpmalware.com/fwm-security/',
			'download_link' => $rel['package'],
			'last_updated'  => $rel['date'],
			'requires_php'  => '7.4',
			'sections'      => array(
				'changelog' => wpautop( esc_html( '' !== trim( $rel['notes'] ) ? $rel['notes'] : 'Version ' . $rel['version'] ) ),
			),
		);
	}

	/**
	 * Forget the cached release (after an update or a manual "Check again").
	 */
	public static function flush() {
		delete_site_transient( self::CACHE );
	}
}

FWMSS_GitHub_Updater::init();
