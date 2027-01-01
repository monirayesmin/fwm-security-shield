<?php
/**
 * Client build only: update control. Not included in the WordPress.org version.
 * Blocks or allows updates for WordPress core, each plugin and each theme.
 * A blocked item does not show an update in WordPress and is never auto-updated.
 *
 * @package FWM_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Update manager.
 */
class FWMSS_Updates {

	const OPT = 'fwmss_updates';

	/**
	 * When true, our filters step aside (used to read the real update data).
	 *
	 * @var bool
	 */
	private static $raw = false;

	/**
	 * Hooks.
	 */
	public static function init() {
		add_filter( 'http_request_args', array( __CLASS__, 'filter_request' ), 99, 2 );
		// Also for premium plugins that bring their own updater, for example Elementor Pro.
		add_filter( 'site_transient_update_plugins', array( __CLASS__, 'strip_plugins' ), PHP_INT_MAX );
		add_filter( 'site_transient_update_themes', array( __CLASS__, 'filter_themes' ), 99 );
		add_filter( 'site_transient_update_core', array( __CLASS__, 'filter_core' ), 99 );
		add_filter( 'auto_update_theme', array( __CLASS__, 'auto_theme' ), 99, 2 );
		add_filter( 'auto_update_core', array( __CLASS__, 'auto_core' ), 99 );
		add_filter( 'plugin_row_meta', array( __CLASS__, 'row_note' ), 10, 2 );
	}

	/**
	 * Saved settings.
	 *
	 * @return array{core:int,all_plugins:int,all_themes:int,plugins:array<string,int>,themes:array<string,int>}
	 */
	public static function get() {
		$o = get_option( self::OPT, array() );
		$o = is_array( $o ) ? $o : array();
		return array(
			'core'        => empty( $o['core'] ) ? 0 : 1,
			'all_plugins' => empty( $o['all_plugins'] ) ? 0 : 1,
			'all_themes'  => empty( $o['all_themes'] ) ? 0 : 1,
			'plugins'     => isset( $o['plugins'] ) && is_array( $o['plugins'] ) ? $o['plugins'] : array(),
			'themes'      => isset( $o['themes'] ) && is_array( $o['themes'] ) ? $o['themes'] : array(),
		);
	}

	/**
	 * Save settings and refresh WordPress's update counters.
	 *
	 * @param array $o Settings.
	 */
	public static function save( array $o ) {
		update_option( self::OPT, $o, false );
		self::refresh_plugins();
	}

	/**
	 * Items with WordPress's own auto-update switched on. Null when this user or site cannot change it.
	 *
	 * @return array{core:?array,plugins:?array,themes:?array}
	 */
	public static function auto_get() {
		require_once ABSPATH . 'wp-admin/includes/update.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		$up  = new WP_Automatic_Updater();
		$off = $up->is_disabled();
		$out = array( 'core' => null, 'plugins' => null, 'themes' => null );
		if ( ! $off && ! defined( 'WP_AUTO_UPDATE_CORE' ) && current_user_can( 'update_core' ) ) {
			$out['core'] = 'enabled' === get_site_option( 'auto_update_core_major', 'unset' ) ? array( 'core' ) : array();
		}
		foreach ( array( 'plugin', 'theme' ) as $type ) {
			if ( ! $off && current_user_can( 'update_' . $type . 's' ) && wp_is_auto_update_enabled_for_type( $type ) ) {
				$out[ $type . 's' ] = array_values( array_filter( (array) get_site_option( 'auto_update_' . $type . 's', array() ), 'is_string' ) );
			}
		}
		return $out;
	}

	/**
	 * Save the auto-update buttons in WordPress's own settings. Blocked items keep their earlier choice.
	 *
	 * @param array $post Posted buttons: type => md5 of the item => 1.
	 * @param array $o    New block settings.
	 */
	public static function auto_save( array $post, array $o ) {
		$now = self::auto_get();
		if ( null !== $now['core'] && ! $o['core'] ) {
			$want = ! empty( $post['core'][ md5( 'core' ) ] );
			if ( $want !== (bool) $now['core'] ) { update_site_option( 'auto_update_core_major', $want ? 'enabled' : 'disabled' ); }
		}
		foreach ( array( 'plugins' => array_keys( get_plugins() ), 'themes' => array_map( 'strval', array_keys( wp_get_themes() ) ) ) as $type => $items ) {
			if ( null === $now[ $type ] || $o[ 'all_' . $type ] ) { continue; }
			$list = $now[ $type ];
			foreach ( $items as $item ) {
				if ( ! empty( $o[ $type ][ $item ] ) ) { continue; }
				$list = array_diff( $list, array( $item ) );
				if ( ! empty( $post[ $type ][ md5( $item ) ] ) ) { $list[] = $item; }
			}
			$list = array_values( array_unique( $list ) );
			if ( array_diff( $list, $now[ $type ] ) || array_diff( $now[ $type ], $list ) ) { update_site_option( 'auto_update_' . $type, $list ); }
		}
	}

	/**
	 * Is updating this plugin blocked?
	 *
	 * @param string $file Plugin file, e.g. akismet/akismet.php.
	 * @return bool
	 */
	public static function plugin_blocked( $file ) {
		$o = self::get();
		return $o['all_plugins'] || ! empty( $o['plugins'][ $file ] );
	}

	/**
	 * Is updating this theme blocked?
	 *
	 * @param string $slug Theme folder name.
	 * @return bool
	 */
	public static function theme_blocked( $slug ) {
		$o = self::get();
		return $o['all_themes'] || ! empty( $o['themes'][ $slug ] );
	}

	/**
	 * Leave blocked plugins out of the update check sent to WordPress.org,
	 * so WordPress never receives an update for them.
	 *
	 * @param array  $args Request arguments.
	 * @param string $url  Request URL.
	 * @return array
	 */
	public static function filter_request( $args, $url ) {
		if ( false === strpos( (string) $url, '://api.wordpress.org/plugins/update-check/' ) || empty( $args['body']['plugins'] ) ) {
			return $args;
		}
		$data = json_decode( (string) $args['body']['plugins'], true );
		if ( ! is_array( $data ) || empty( $data['plugins'] ) ) {
			return $args;
		}
		foreach ( array_keys( $data['plugins'] ) as $file ) {
			if ( self::plugin_blocked( $file ) ) {
				unset( $data['plugins'][ $file ] );
			}
		}
		if ( isset( $data['active'] ) && is_array( $data['active'] ) ) {
			$data['active'] = array_values( array_filter( $data['active'], array( __CLASS__, 'not_blocked' ) ) );
		}
		$args['body']['plugins'] = wp_json_encode( $data );
		return $args;
	}

	/**
	 * Callback: plugin is not blocked.
	 *
	 * @param string $file Plugin file.
	 * @return bool
	 */
	public static function not_blocked( $file ) {
		return ! self::plugin_blocked( $file );
	}

	/**
	 * Ask WordPress.org again so the new choices show right away.
	 */
	public static function refresh_plugins() {
		if ( ! function_exists( 'wp_update_plugins' ) ) {
			require_once ABSPATH . 'wp-includes/update.php';
		}
		delete_site_transient( 'update_plugins' );
		wp_update_plugins();
	}

	/**
	 * Remove updates for blocked plugins from the update data, also of premium plugins that bring their own updater (e.g. Elementor Pro).
	 *
	 * @param mixed $t Update data.
	 * @return mixed
	 */
	public static function strip_plugins( $t ) {
		if ( self::$raw || ! is_object( $t ) || empty( $t->response ) || ! is_array( $t->response ) ) {
			return $t;
		}
		foreach ( array_keys( $t->response ) as $file ) {
			if ( self::plugin_blocked( $file ) ) {
				unset( $t->response[ $file ] );
			}
		}
		return $t;
	}

	/**
	 * Hide theme updates.
	 *
	 * @param mixed $t Transient.
	 * @return mixed
	 */
	public static function filter_themes( $t ) {
		if ( self::$raw || ! is_object( $t ) || empty( $t->response ) || ! is_array( $t->response ) ) {
			return $t;
		}
		foreach ( array_keys( $t->response ) as $slug ) {
			if ( self::theme_blocked( $slug ) ) {
				unset( $t->response[ $slug ] );
			}
		}
		return $t;
	}

	/**
	 * Hide WordPress core updates.
	 *
	 * @param mixed $t Transient.
	 * @return mixed
	 */
	public static function filter_core( $t ) {
		if ( self::$raw || ! is_object( $t ) || ! self::get()['core'] ) {
			return $t;
		}
		$t->updates = array();
		return $t;
	}

	/**
	 * No auto-update for a blocked theme.
	 *
	 * @param bool|null $update Current value.
	 * @param object    $item   Theme data.
	 * @return bool|null
	 */
	public static function auto_theme( $update, $item ) {
		return ( is_object( $item ) && isset( $item->theme ) && self::theme_blocked( $item->theme ) ) ? false : $update;
	}

	/**
	 * No core auto-update while core is blocked.
	 *
	 * @param bool $update Current value.
	 * @return bool
	 */
	public static function auto_core( $update ) {
		return self::get()['core'] ? false : $update;
	}

	/**
	 * Small note on the Plugins screen for blocked plugins.
	 *
	 * @param string[] $meta Row links.
	 * @param string   $file Plugin file.
	 * @return string[]
	 */
	public static function row_note( $meta, $file ) {
		if ( self::plugin_blocked( $file ) && current_user_can( 'manage_options' ) ) {
			$meta[] = '<span style="color:#b32d2e">' . esc_html__( 'Updates blocked by FWM Security', 'fwm-security-shield' ) . '</span>';
		}
		return $meta;
	}

	/**
	 * Real update data, ignoring our blocks (for the settings screen).
	 *
	 * @return array{plugins:array,themes:array,core:string}
	 */
	public static function available() {
		self::$raw = true;
		$p    = get_site_transient( 'update_plugins' );
		$t    = get_site_transient( 'update_themes' );
		$c    = get_site_transient( 'update_core' );
		self::$raw = false;
		$core = '';
		if ( is_object( $c ) && ! empty( $c->updates ) && is_array( $c->updates ) ) {
			foreach ( $c->updates as $u ) {
				if ( isset( $u->response, $u->current ) && 'upgrade' === $u->response ) {
					$core = (string) $u->current;
					break;
				}
			}
		}
		$plugins = array();
		if ( is_object( $p ) && ! empty( $p->response ) ) {
			foreach ( $p->response as $file => $info ) {
				$plugins[ $file ] = is_object( $info ) && isset( $info->new_version ) ? (string) $info->new_version : '';
			}
		}
		$themes = array();
		if ( is_object( $t ) && ! empty( $t->response ) ) {
			foreach ( $t->response as $slug => $info ) {
				$themes[ $slug ] = is_array( $info ) && isset( $info['new_version'] ) ? (string) $info['new_version'] : '';
			}
		}
		return array(
			'plugins' => $plugins,
			'themes'  => $themes,
			'core'    => $core,
		);
	}
}
