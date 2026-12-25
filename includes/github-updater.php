<?php
/**
 * Client build only: updates from GitHub Releases.
 *
 * Uses WordPress's own "Update URI" support (WordPress 5.8+). The release workflow
 * adds "Update URI: https://github.com/OWNER/REPO" to the plugin header of the client
 * build, and WordPress then asks this file for updates instead of WordPress.org.
 * Not included in the WordPress.org version.
 *
 * @package FWM_Security_Shield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * GitHub release updater.
 */
class FWMSS_GitHub_Updater {

	const ASSET = 'fwm-security-shield-client.zip';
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
	 * Latest release from GitHub (cached for 6 hours, 1 hour after an error).
	 *
	 * @return array|null
	 */
	public static function release() {
		$cached = get_site_transient( self::CACHE );
		if ( is_array( $cached ) ) {
			return empty( $cached['version'] ) ? null : $cached;
		}
		$r = wp_remote_get(
			'https://api.github.com/repos/' . self::repo() . '/releases/latest',
			array(
				'timeout' => 10,
				'headers' => array(
					'Accept'     => 'application/vnd.github+json',
					'User-Agent' => 'FWM-Security-Shield/' . FWMSS_VER . '; ' . home_url(),
				),
			)
		);
		$out = array();
		if ( ! is_wp_error( $r ) && 200 === (int) wp_remote_retrieve_response_code( $r ) ) {
			$j = json_decode( wp_remote_retrieve_body( $r ), true );
			if ( is_array( $j ) && ! empty( $j['tag_name'] ) && empty( $j['draft'] ) && empty( $j['prerelease'] ) ) {
				foreach ( (array) ( isset( $j['assets'] ) ? $j['assets'] : array() ) as $a ) {
					if ( isset( $a['name'], $a['browser_download_url'] ) && self::ASSET === $a['name'] ) {
						$out = array(
							'version' => ltrim( (string) $j['tag_name'], 'vV' ),
							'package' => (string) $a['browser_download_url'],
							'url'     => isset( $j['html_url'] ) ? (string) $j['html_url'] : 'https://github.com/' . self::repo(),
							'notes'   => isset( $j['body'] ) ? (string) $j['body'] : '',
							'date'    => isset( $j['published_at'] ) ? (string) $j['published_at'] : '',
						);
						break;
					}
				}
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
			'icons'        => array(),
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
			'name'          => 'FWM Security Shield',
			'slug'          => 'fwm-security-shield',
			'version'       => $rel['version'],
			'author'        => '<a href="https://fixwpmalware.com/">Fix WP Malware</a>',
			'homepage'      => 'https://fixwpmalware.com/',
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
