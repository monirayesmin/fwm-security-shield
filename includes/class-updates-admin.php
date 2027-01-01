<?php
/**
 * Client build only: the Updates tab. Not included in the WordPress.org version.
 *
 * @package FWM_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Updates screen.
 */
class FWMSS_Updates_Admin {

	/**
	 * Save the Updates tab. Nonce is checked in handle().
	 */
	public static function save_updates() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- checked in handle().
		$post_p = isset( $_POST['upd_plugin'] ) && is_array( $_POST['upd_plugin'] ) ? map_deep( wp_unslash( $_POST['upd_plugin'] ), 'sanitize_key' ) : array();
		$post_t = isset( $_POST['upd_theme'] ) && is_array( $_POST['upd_theme'] ) ? map_deep( wp_unslash( $_POST['upd_theme'] ), 'sanitize_key' ) : array();
		$o      = array(
			'core'        => ( isset( $_POST['upd_core'] ) && 'block' === sanitize_key( wp_unslash( $_POST['upd_core'] ) ) ) ? 1 : 0,
			'all_plugins' => empty( $_POST['upd_all_plugins'] ) ? 0 : 1,
			'all_themes'  => empty( $_POST['upd_all_themes'] ) ? 0 : 1,
			'plugins'     => array(),
			'themes'      => array(),
		);
		// phpcs:enable
		foreach ( array_keys( get_plugins() ) as $file ) {
			$k = md5( $file );
			if ( isset( $post_p[ $k ] ) && 'block' === $post_p[ $k ] ) {
				$o['plugins'][ $file ] = 1;
			}
		}
		foreach ( array_keys( wp_get_themes() ) as $slug ) {
			$k = md5( $slug );
			if ( isset( $post_t[ $k ] ) && 'block' === $post_t[ $k ] ) {
				$o['themes'][ $slug ] = 1;
			}
		}
		$post_a = isset( $_POST['upd_auto'] ) && is_array( $_POST['upd_auto'] ) ? map_deep( wp_unslash( $_POST['upd_auto'] ), 'sanitize_key' ) : array(); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked in handle().
		FWMSS_Updates::auto_save( $post_a, $o );
		FWMSS_Updates::save( $o );
	}

	/**
	 * Auto-update button. Empty when this site does not allow the choice.
	 *
	 * @param string     $type    core, plugins or themes.
	 * @param string     $item    Plugin file or theme folder.
	 * @param string     $name    Name for screen readers.
	 * @param array|null $on      Items with auto-update on.
	 * @param bool       $blocked Updates are blocked.
	 * @return string
	 */
	public static function auto_btn( $type, $item, $name, $on, $blocked ) {
		if ( null === $on ) { return ''; }
		/* translators: %s: plugin or theme name. */
		$label = sprintf( __( 'Auto-update %s', 'fwm-security-shield' ), wp_strip_all_tags( (string) $name ) );
		$field = 'upd_auto[' . $type . '][' . md5( $item ) . ']';
		return '<label class="fwmss-auto' . ( $blocked ? ' is-locked' : '' ) . '"><input type="checkbox" name="' . esc_attr( $field ) . '" value="1" aria-label="' . esc_attr( $label ) . '"' . checked( in_array( $item, $on, true ), true, false ) . '><span>' . esc_html__( 'Auto-update:', 'fwm-security-shield' ) . ' <b class="is-yes">' . esc_html__( 'On', 'fwm-security-shield' ) . '</b><b class="is-no">' . esc_html__( 'Off', 'fwm-security-shield' ) . '</b></span></label>';
	}

	/**
	 * Allowed / Blocked switch.
	 *
	 * @param string $name    Field name.
	 * @param bool   $blocked Current state.
	 * @param bool   $locked  Shown as blocked by the "block all" switch.
	 * @return string
	 */
	public static function seg( $name, $blocked, $locked = false ) {
		$id = 'fwmss-' . md5( $name );
		$h  = '<span class="fwmss-seg' . ( $locked ? ' is-locked' : '' ) . '">';
		$h .= '<input type="radio" id="' . esc_attr( $id ) . '-a" name="' . esc_attr( $name ) . '" value="allow"' . checked( ! $blocked, true, false ) . '><label for="' . esc_attr( $id ) . '-a">Allowed</label>';
		$h .= '<input type="radio" id="' . esc_attr( $id ) . '-b" name="' . esc_attr( $name ) . '" value="block"' . checked( $blocked, true, false ) . '><label for="' . esc_attr( $id ) . '-b">Blocked</label>';
		return $h . '</span>';
	}

	public static function tab_updates() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$o     = FWMSS_Updates::get();
		$avail = FWMSS_Updates::available();
		$kses  = array(
			'span'  => array( 'class' => true ),
			'input' => array( 'type' => true, 'id' => true, 'name' => true, 'value' => true, 'checked' => true, 'aria-label' => true ),
			'label' => array( 'for' => true, 'class' => true ),
			'b'     => array( 'class' => true ),
		);
		$status = function ( $new ) {
			return '' !== $new ? '<span class="fwmss-upd-new">Update available: ' . esc_html( $new ) . '</span>' : '<span class="fwmss-note">Up to date</span>';
		};

		echo '<form method="post" class="fwmss-form">';
		wp_nonce_field( 'fwmss_save', 'fwmss_nonce' );
		echo '<input type="hidden" name="fwmss_action" value="updates"><input type="hidden" name="fwmss_tab" value="updates">';
		echo '<div class="fwmss-box"><h2>Update control</h2><p class="fwmss-intro">Block updates for anything you do not want changed, for example a customized theme or a plugin that breaks after updating. A blocked item does not show an update in WordPress and is never updated automatically. Set it back to Allowed to see and install updates again.</p><p class="fwmss-intro">' . esc_html__( 'Turn on auto-update to let WordPress install new versions by itself. This is the same setting as on the Plugins, Themes and Updates screens.', 'fwm-security-shield' ) . '</p></div>';
		$auto = FWMSS_Updates::auto_get();

		FWMSS_Admin::subnav( array( 'upd-core' => 'WordPress core', 'upd-plugins' => 'Plugins', 'upd-themes' => 'Themes' ) );
		echo '<div class="fwmss-pane" id="pane-upd-core" data-pane="upd-core"><div class="fwmss-box"><h2>WordPress core</h2><table class="fwmss-upd"><tr><td class="fwmss-upd-name"><strong>WordPress</strong><span class="fwmss-note">Version ' . esc_html( get_bloginfo( 'version' ) ) . '</span></td><td>' . wp_kses_post( $status( $avail['core'] ) ) . '</td><td class="fwmss-upd-seg">' . wp_kses( self::auto_btn( 'core', 'core', 'WordPress', $auto['core'], (bool) $o['core'] ) . self::seg( 'upd_core', (bool) $o['core'] ), $kses ) . '</td></tr></table>';
		echo '<p class="fwmss-note">Blocking core also stops security releases. Only block it for a short time, and keep plugins and themes up to date.</p>' . ( null === $auto['core'] ? '' : '<p class="fwmss-note">' . esc_html__( 'Auto-update On installs every new WordPress version. Off installs only small maintenance and security releases.', 'fwm-security-shield' ) . '</p>' ) . '</div></div>';

		echo '<div class="fwmss-pane" id="pane-upd-plugins" data-pane="upd-plugins"><div class="fwmss-box"><h2>Plugins</h2>';
		echo '<label class="fwmss-row"><span class="fwmss-switch"><input type="checkbox" name="upd_all_plugins" value="1"' . checked( (bool) $o['all_plugins'], true, false ) . '><i></i></span><span class="fwmss-row-t"><strong>Block updates for all plugins</strong><em>Overrides the choices below.</em></span></label>';
		echo '<table class="fwmss-upd">';
		foreach ( get_plugins() as $file => $data ) {
			$new  = isset( $avail['plugins'][ $file ] ) ? $avail['plugins'][ $file ] : '';
			$stat = FWMSS_Updates::plugin_blocked( $file ) ? '<span class="fwmss-note">Updates blocked</span>' : $status( $new );
			echo '<tr><td class="fwmss-upd-name"><strong>' . esc_html( $data['Name'] ) . '</strong><span class="fwmss-note">Version ' . esc_html( $data['Version'] ) . ( is_plugin_active( $file ) ? '' : ' · inactive' ) . '</span></td><td>' . wp_kses_post( $stat ) . '</td><td class="fwmss-upd-seg">' . wp_kses( self::auto_btn( 'plugins', $file, $data['Name'], $auto['plugins'], FWMSS_Updates::plugin_blocked( $file ) ) . self::seg( 'upd_plugin[' . md5( $file ) . ']', ! empty( $o['plugins'][ $file ] ), (bool) $o['all_plugins'] ), $kses ) . '</td></tr>';
		}
		echo '</table></div></div>';

		echo '<div class="fwmss-pane" id="pane-upd-themes" data-pane="upd-themes"><div class="fwmss-box"><h2>Themes</h2>';
		echo '<label class="fwmss-row"><span class="fwmss-switch"><input type="checkbox" name="upd_all_themes" value="1"' . checked( (bool) $o['all_themes'], true, false ) . '><i></i></span><span class="fwmss-row-t"><strong>Block updates for all themes</strong><em>Overrides the choices below.</em></span></label><table class="fwmss-upd">';
		$active = get_stylesheet();
		foreach ( wp_get_themes() as $slug => $theme ) {
			$new = isset( $avail['themes'][ $slug ] ) ? $avail['themes'][ $slug ] : '';
			echo '<tr><td class="fwmss-upd-name"><strong>' . esc_html( $theme->get( 'Name' ) ) . '</strong><span class="fwmss-note">Version ' . esc_html( $theme->get( 'Version' ) ) . ( $slug === $active ? ' · active' : '' ) . '</span></td><td>' . wp_kses_post( $status( $new ) ) . '</td><td class="fwmss-upd-seg">' . wp_kses( self::auto_btn( 'themes', $slug, $theme->get( 'Name' ), $auto['themes'], FWMSS_Updates::theme_blocked( $slug ) ) . self::seg( 'upd_theme[' . md5( $slug ) . ']', ! empty( $o['themes'][ $slug ] ), (bool) $o['all_themes'] ), $kses ) . '</td></tr>';
		}
		echo '</table></div></div>';
		echo '<p><button type="submit" class="button button-primary button-large">Save update settings</button></p></form>';
	}
}
