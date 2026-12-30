<?php
/**
 * Settings screen.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class FWMSS_Admin {
	const SLUG = 'fwm-security-shield';

	private static $tabs = array(
		'overview'  => 'Overview',
		'scan'      => 'Malware Scan',
		'firewall'  => 'Firewall',
		'login'     => 'Login Protection',
		'hardening' => 'Hardening',
		'headers'   => 'Security Headers',
		'ssl'       => 'SSL & HTTPS',
		'updates'   => 'Updates',
	);

	/** Settings keys per tab, with their type. */
	private static function fields() {
		return array(
			'headers'   => array(
				'hdr_enable' => 'bool', 'hdr_hsts' => 'bool', 'hdr_hsts_age' => 'int', 'hdr_hsts_sub' => 'bool',
				'hdr_csp' => 'bool', 'hdr_csp_value' => 'text', 'hdr_xfo' => 'bool', 'hdr_nosniff' => 'bool',
				'hdr_referrer' => 'bool', 'hdr_permissions' => 'bool', 'hdr_poweredby' => 'bool', 'hdr_mode' => 'mode',
			),
			'login'     => array(
				'login_url_enable' => 'bool', 'login_slug' => 'slug', 'login_block' => 'block', 'login_page' => 'int',
				'cap_enable' => 'bool', 'cap_site' => 'key', 'cap_secret' => 'key', 'cap_login' => 'bool', 'cap_lost' => 'bool', 'cap_register' => 'bool', 'cap_forms' => 'bool', 'cap_comments' => 'bool',
				'lim_enable' => 'bool', 'lim_t1_attempts' => 'int', 'lim_t1_minutes' => 'int', 'lim_t2_attempts' => 'int', 'lim_t2_minutes' => 'int',
				'lim_t3_attempts' => 'int', 'lim_t3_minutes' => 'int', 'lim_reset_hours' => 'int', 'lim_generic' => 'bool', 'lim_notify' => 'bool',
				'lim_ip_source' => 'ipsrc', 'lim_whitelist' => 'ips',
				'tfa_enable' => 'bool', 'tfa_roles' => 'roles',
			),
			'firewall'  => array(
				'fw_enable' => 'bool', 'fw_rules' => 'bool', 'fw_bots' => 'bool', 'fw_block_ips' => 'cidrs', 'fw_allow_ips' => 'cidrs', 'fw_message' => 'line',
				'geo_enable' => 'bool', 'geo_scope' => 'gscope', 'geo_mode' => 'gmode', 'geo_countries' => 'countries', 'geo_source' => 'gsrc',
				'geo_tor' => 'bool', 'geo_unknown' => 'bool', 'geo_bots' => 'bool',
			),
			'ssl'       => array(
				'ssl_redirect' => 'redir', 'ssl_mixed' => 'bool', 'ssl_proxy' => 'bool',
			),
			'hardening' => array(
				'h_hide_version' => 'bool', 'h_xmlrpc' => 'bool', 'h_rest_users' => 'bool', 'h_author_scan' => 'bool',
				'h_block_files' => 'bool', 'h_no_indexes' => 'bool', 'h_uploads_php' => 'bool', 'h_file_edit' => 'bool', 'h_app_passwords' => 'bool',
			),
		);
	}

	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_head', array( __CLASS__, 'menu_icon_css' ) );
		add_action( 'admin_init', array( __CLASS__, 'handle' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( FWMSS_FILE ), array( __CLASS__, 'links' ) );
	}

	public static function links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( self::url() ) . '">Settings</a>' );
		return $links;
	}

	public static function url( $tab = 'overview', $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => self::SLUG, 'tab' => $tab ), $args ), admin_url( 'admin.php' ) );
	}

	public static function menu_icon_css() {
		echo '<style>#adminmenu .toplevel_page_' . esc_attr( self::SLUG ) . ' .wp-menu-image img{opacity:1;width:20px;height:20px;padding-top:7px}</style>';
	}

	public static function menu() {
		add_menu_page( 'FWM Security', 'FWM Security', 'manage_options', self::SLUG, array( __CLASS__, 'page' ), FWMSS_URL . 'assets/logo-menu.png?v=' . FWMSS_VER, 81 );
	}

	public static function assets( $hook ) {
		if ( 'toplevel_page_' . self::SLUG !== $hook ) { return; }
		wp_enqueue_style( 'fwmss-admin', FWMSS_URL . 'assets/admin.css', array(), FWMSS_VER );
		wp_enqueue_script( 'fwmss-admin', FWMSS_URL . 'assets/admin.js', array(), FWMSS_VER, true );
		wp_localize_script(
			'fwmss-admin',
			'FWMSS',
			array(
				'ajax'  => admin_url( 'admin-ajax.php' ),
				'nonce' => wp_create_nonce( 'fwmss_ajax' ),
				'report' => FWMSS_Scanner::allowed() ? FWMSS_Scanner::for_screen( get_option( FWMSS_Scanner::REPORT, null ) ) : null,
				'scan'   => FWMSS_Scanner::texts(),
				'job'    => FWMSS_Scanner::allowed() ? FWMSS_Scanner::status() : null,
				'note'   => FWMSS_Scanner::allowed() ? FWMSS_Scanner::note() : null,
				'dl'     => wp_nonce_url( admin_url( 'admin-post.php?action=fwmss_scan_report' ), 'fwmss_scan_report' ),
				'help'   => 'https://fixwpmalware.com/services/wordpress-malware-removal/',
				'i18n'  => array(
					'checking'  => __( 'Checking the SSL certificate…', 'fwm-security-shield' ),
					'replacing' => __( 'Updating links in the database…', 'fwm-security-shield' ),
					'dry'       => __( 'Test run finished. Nothing was changed.', 'fwm-security-shield' ),
					'replaced'  => __( 'Done. Updated', 'fwm-security-shield' ),
					'found'     => __( 'Found', 'fwm-security-shield' ),
					'links'     => __( 'links', 'fwm-security-shield' ),
					'rows'      => __( 'rows', 'fwm-security-shield' ),
					'final'     => __( 'Switching the site to https and turning on the redirect…', 'fwm-security-shield' ),
					'finished'  => __( 'Your site now runs on https. Log in again at the https address:', 'fwm-security-shield' ),
					'partial'   => __( 'Almost done: fix the items above, then run the fix again.', 'fwm-security-shield' ),
					'confirm'   => __( 'Have you made a full backup of the database? This changes every matching link in the database.', 'fwm-security-shield' ),
					'continue'  => __( 'The check failed. Continue anyway? Only do this if the https address shows a padlock in your browser.', 'fwm-security-shield' ),
					'error'     => __( 'Error:', 'fwm-security-shield' ),
				),
			)
		);
	}

	private static function current_tab() {
		$t = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'overview'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only picks which tab to show.
		if ( 'lockouts' === $t ) { return 'login'; }
		return isset( self::$tabs[ $t ] ) ? $t : 'overview';
	}

	/* ------------------------------------------------------------ save */

	public static function handle() {
		if ( ! isset( $_POST['fwmss_action'] ) || ! current_user_can( 'manage_options' ) ) { return; }
		check_admin_referer( 'fwmss_save', 'fwmss_nonce' );
		$action = sanitize_key( wp_unslash( $_POST['fwmss_action'] ) );
		$tab    = isset( $_POST['fwmss_tab'] ) ? sanitize_key( wp_unslash( $_POST['fwmss_tab'] ) ) : 'overview';

		if ( 'unlock' === $action ) {
			$ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
			if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) { FWMSS_Limiter::unlock( $ip ); }
			wp_safe_redirect( self::url( 'login', array( 'fwmss_msg' => 'unlocked' ) ) . '#blocked' );
			exit;
		}
		if ( 'clearlog' === $action ) {
			delete_option( FWMSS_Limiter::LOG );
			wp_safe_redirect( self::url( 'login', array( 'fwmss_msg' => 'cleared' ) ) . '#blocked' );
			exit;
		}
		if ( 'fwlog_clear' === $action ) {
			delete_option( FWMSS_Firewall::LOG );
			wp_safe_redirect( self::url( 'firewall', array( 'fwmss_msg' => 'cleared' ) ) );
			exit;
		}
		if ( 'geo_update' === $action ) {
			$r = FWMSS_Firewall::download_geo();
			set_transient( 'fwmss_notes_' . get_current_user_id(), array( true === $r ? 'Country database updated.' : esc_html( 'Country database: ' . $r ) ), 60 );
			wp_safe_redirect( self::url( 'firewall' ) );
			exit;
		}
		if ( 'updates' === $action ) {
			self::save_updates();
			wp_safe_redirect( self::url( 'updates', array( 'fwmss_msg' => 'saved' ) ) );
			exit;
		}
		if ( 'quick' === $action ) {
			// Recommended settings in one click (login URL stays as it is).
			$d = FWMSS::defaults();
			$keep = array( 'login_url_enable', 'login_slug', 'login_block', 'login_page', 'cap_enable', 'cap_site', 'cap_secret', 'cap_elementor', 'lim_whitelist', 'lim_ip_source', 'ssl_redirect', 'ssl_mixed', 'ssl_proxy' );
			$new = array();
			foreach ( $d as $k => $v ) { if ( ! in_array( $k, $keep, true ) ) { $new[ $k ] = $v; } }
			FWMSS::save( $new );
			$notes = FWMSS_Htaccess::write();
			self::purge();
			set_transient( 'fwmss_notes_' . get_current_user_id(), $notes, 60 );
			wp_safe_redirect( self::url( 'overview', array( 'fwmss_msg' => 'quick' ) ) );
			exit;
		}
		if ( 'save' !== $action ) { return; }

		$fields = self::fields();
		if ( ! isset( $fields[ $tab ] ) ) { return; }
		$old  = FWMSS::all();
		$new  = array();
		$errs = array();
		foreach ( $fields[ $tab ] as $key => $type ) {
			$raw = isset( $_POST[ $key ] ) ? wp_unslash( $_POST[ $key ] ) : null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.NonceVerification.Missing -- nonce checked in handle(); each value is sanitized by its field type below.
			switch ( $type ) {
				case 'bool':  $new[ $key ] = $raw ? 1 : 0; break;
				case 'int':   $new[ $key ] = max( 0, (int) $raw ); break;
				case 'text':  $new[ $key ] = sanitize_textarea_field( (string) $raw ); break;
				case 'key':   $new[ $key ] = preg_replace( '/[^A-Za-z0-9_\-]/', '', (string) $raw ); break;
				case 'mode':  $new[ $key ] = in_array( $raw, array( 'auto', 'php' ), true ) ? $raw : 'auto'; break;
				case 'block': $new[ $key ] = in_array( $raw, array( 'page', 'home' ), true ) ? $raw : '404'; break;
				case 'roles':
					$valid       = array_keys( wp_roles()->get_names() );
					$new[ $key ] = implode( ',', array_intersect( array_map( 'sanitize_key', (array) $raw ), $valid ) );
					break;
				case 'redir':
					$new[ $key ] = in_array( $raw, array( 'off', 'php', 'htaccess' ), true ) ? $raw : 'off';
					if ( 'htaccess' === $new[ $key ] && ! ( FWMSS::is_apache_like() && FWMSS_Htaccess::writable( FWMSS_Htaccess::root_file() ) ) ) {
						$new[ $key ] = 'php';
						$errs[]      = 'The .htaccess redirect needs an Apache or LiteSpeed server with a writable .htaccess file, so the PHP redirect was used instead.';
					}
					break;
				case 'ipsrc': $new[ $key ] = in_array( $raw, array( 'remote', 'cf', 'xff' ), true ) ? $raw : 'remote'; break;
				case 'ips':
					$ips = preg_split( '/[\s,]+/', (string) $raw, -1, PREG_SPLIT_NO_EMPTY );
					$new[ $key ] = implode( "\n", array_filter( $ips, function ( $i ) { return (bool) filter_var( $i, FILTER_VALIDATE_IP ); } ) );
					break;
				case 'cidrs':
					$ips = preg_split( '/[\s,]+/', (string) $raw, -1, PREG_SPLIT_NO_EMPTY );
					$new[ $key ] = implode( "\n", array_filter( $ips, function ( $i ) {
						if ( false === strpos( $i, '/' ) ) { return (bool) filter_var( $i, FILTER_VALIDATE_IP ); }
						list( $a, $m ) = explode( '/', $i, 2 );
						return filter_var( $a, FILTER_VALIDATE_IP ) && ctype_digit( $m ) && (int) $m <= ( false !== strpos( $a, ':' ) ? 128 : 32 );
					} ) );
					break;
				case 'line':   $new[ $key ] = sanitize_text_field( (string) $raw ); break;
				case 'gscope': $new[ $key ] = 'site' === $raw ? 'site' : 'login'; break;
				case 'gmode':  $new[ $key ] = 'allow' === $raw ? 'allow' : 'block'; break;
				case 'gsrc':   $new[ $key ] = in_array( $raw, array( 'auto', 'cloudflare', 'database' ), true ) ? $raw : 'auto'; break;
				case 'countries':
					$valid = array_keys( include FWMSS_DIR . 'includes/countries.php' );
					$new[ $key ] = implode( ',', array_values( array_intersect( array_map( 'strtoupper', array_map( 'sanitize_key', (array) $raw ) ), $valid ) ) );
					break;
				case 'slug':
					$new[ $key ] = sanitize_title( (string) $raw );
					break;
			}
		}

		if ( 'login' === $tab ) {
			foreach ( array( 'lim_t1_attempts', 'lim_t2_attempts', 'lim_t3_attempts', 'lim_t1_minutes', 'lim_t2_minutes', 'lim_t3_minutes', 'lim_reset_hours' ) as $k ) {
				$new[ $k ] = max( 1, (int) $new[ $k ] );
			}
			if ( $new['login_url_enable'] ) {
				$slug = $new['login_slug'];
				if ( '' === $slug ) { $errs[] = 'Please enter a login address before turning on the custom login URL.'; }
				elseif ( in_array( $slug, FWMSS_Login_URL::reserved(), true ) ) { $errs[] = '"' . $slug . '" is reserved by WordPress. Please choose another login address.'; }
				elseif ( get_page_by_path( $slug, OBJECT, array( 'page', 'post' ) ) ) { $errs[] = 'A page or post already uses "' . $slug . '". Please choose another login address.'; }
				if ( $errs ) { $new['login_url_enable'] = 0; }
			}
			if ( 'page' === $new['login_block'] && ( 'page' !== get_post_type( $new['login_page'] ) || 'publish' !== get_post_status( $new['login_page'] ) ) ) {
				$errs[] = __( 'Please choose a published page for blocked visitors. Until then they see the 404 page.', 'fwm-security-shield' );
				$new['login_block'] = '404';
				$new['login_page']  = 0;
			}
			if ( $new['cap_enable'] && ( '' === $new['cap_site'] || '' === $new['cap_secret'] ) ) {
				$errs[] = 'reCAPTCHA needs both the Site key and the Secret key. It stays off until both are added.';
				$new['cap_enable'] = 0;
			}
		}

		if ( 'firewall' === $tab ) {
			$me = FWMSS_Limiter::ip();
			foreach ( array_filter( explode( "\n", $new['fw_block_ips'] ) ) as $e ) {
				if ( $e === $me || ( false !== strpos( $e, '/' ) && FWMSS::ip_in( $me, $e ) ) ) {
					$errs[] = 'Your own IP address (' . $me . ') was in the block list, so it was removed.';
					$new['fw_block_ips'] = implode( "\n", array_diff( explode( "\n", $new['fw_block_ips'] ), array( $e ) ) );
				}
			}
			if ( $new['geo_enable'] ) {
				if ( 'cloudflare' !== $new['geo_source'] && ! FWMSS_Firewall::geo_status()['installed'] ) {
					$r = FWMSS_Firewall::download_geo();
					if ( true !== $r ) { $errs[] = 'Country database: ' . $r; }
				}
				if ( '' === $new['geo_countries'] && 'allow' === $new['geo_mode'] ) {
					$errs[] = 'Allow-only mode needs at least one country. Country blocking stays off.';
					$new['geo_enable'] = 0;
				} else {
					$cc  = FWMSS_Firewall::country( $me );
					$lst = array_filter( explode( ',', $new['geo_countries'] ) );
					$bad = ( 'T1' === $cc && $new['geo_tor'] ) || ( '' === $cc && $new['geo_unknown'] ) || ( '' !== $cc && 'T1' !== $cc && ( 'allow' === $new['geo_mode'] ? ! in_array( $cc, $lst, true ) : in_array( $cc, $lst, true ) ) );
					if ( $bad && ! in_array( $me, array_filter( explode( "\n", $new['fw_allow_ips'] ) ), true ) ) {
						$errs[] = 'Safety lock: these settings would block your own connection (' . ( '' === $cc ? 'unknown country' : $cc ) . ', IP ' . $me . '). Country blocking stays off. Change the countries, or add your IP to the allow list.';
						$new['geo_enable'] = 0;
					}
				}
			}
		}

		FWMSS::save( $new );
		if ( 'firewall' === $tab ) { FWMSS_Firewall::sync_cache_cookie( $new['fw_enable'] && $new['geo_enable'] && 'site' === $new['geo_scope'] ); }
		$notes = FWMSS_Htaccess::write();
		self::purge();
		if ( 'login' === $tab ) {
			FWMSS_Login_URL::reset_404();
			if ( FWMSS_Login_URL::active() && 'home' !== $new['login_block'] ) { FWMSS_Login_URL::queue_404(); }
		}

		// Email the new login address so the owner cannot lose it.
		if ( 'login' === $tab && $new['login_url_enable'] && ( ! $old['login_url_enable'] || $old['login_slug'] !== $new['login_slug'] ) ) {
			$url = FWMSS_Login_URL::url();
			wp_mail( get_option( 'admin_email' ), '[' . wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) . '] Your new login address', "Your WordPress login address has changed.\n\nNew login URL: " . $url . "\n\nwp-login.php and /wp-admin/ are now hidden from visitors who are not logged in. Please bookmark the new address.\n\nIf you ever get locked out, add this line to wp-config.php:\ndefine( 'FWMSS_DISABLE_LOGIN_URL', true );\n\nFWM Security by Fix WP Malware" );
			$notes[] = 'Your new login URL is <a href="' . esc_url( $url ) . '"><strong>' . esc_html( $url ) . '</strong></a>. We also emailed it to ' . esc_html( get_option( 'admin_email' ) ) . '. Bookmark it now.';
		}

		set_transient( 'fwmss_notes_' . get_current_user_id(), array_merge( array_map( 'esc_html', $errs ), $notes ), 60 );
		wp_safe_redirect( self::url( $tab, array( 'fwmss_msg' => $errs ? 'partial' : 'saved' ) ) );
		exit;
	}

	/**
	 * Save the Updates tab. Nonce is checked in handle().
	 */
	private static function save_updates() {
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
	private static function auto_btn( $type, $item, $name, $on, $blocked ) {
		if ( null === $on ) { return ''; }
		/* translators: %s: plugin or theme name. */
		$label = sprintf( __( 'Auto-update %s', 'fwm-security-shield' ), wp_strip_all_tags( (string) $name ) );
		$field = 'upd_auto[' . $type . '][' . md5( $item ) . ']';
		return '<label class="fwmss-auto' . ( $blocked ? ' is-locked' : '' ) . '"><input type="checkbox" name="' . esc_attr( $field ) . '" value="1" aria-label="' . esc_attr( $label ) . '"' . checked( in_array( $item, $on, true ), true, false ) . '><span>' . esc_html__( 'Auto-update:', 'fwm-security-shield' ) . ' <b class="is-yes">' . esc_html__( 'On', 'fwm-security-shield' ) . '</b><b class="is-no">' . esc_html__( 'Off', 'fwm-security-shield' ) . '</b></span></label>';
	}

	/**
	 * Sub-menu inside a tab. Panes are switched in the browser, so one Save keeps all fields.
	 *
	 * @param array<string,string> $items Pane id => label.
	 */
	private static function subnav( array $items ) {
		echo '<nav class="fwmss-subnav">';
		$first = true;
		foreach ( $items as $id => $label ) {
			echo '<a href="#' . esc_attr( $id ) . '" data-pane="' . esc_attr( $id ) . '"' . ( $first ? ' class="is-active"' : '' ) . '>' . esc_html( $label ) . '</a>';
			$first = false;
		}
		echo '</nav>';
	}

	/**
	 * Allowed / Blocked switch.
	 *
	 * @param string $name    Field name.
	 * @param bool   $blocked Current state.
	 * @param bool   $locked  Shown as blocked by the "block all" switch.
	 * @return string
	 */
	private static function seg( $name, $blocked, $locked = false ) {
		$id = 'fwmss-' . md5( $name );
		$h  = '<span class="fwmss-seg' . ( $locked ? ' is-locked' : '' ) . '">';
		$h .= '<input type="radio" id="' . esc_attr( $id ) . '-a" name="' . esc_attr( $name ) . '" value="allow"' . checked( ! $blocked, true, false ) . '><label for="' . esc_attr( $id ) . '-a">Allowed</label>';
		$h .= '<input type="radio" id="' . esc_attr( $id ) . '-b" name="' . esc_attr( $name ) . '" value="block"' . checked( $blocked, true, false ) . '><label for="' . esc_attr( $id ) . '-b">Blocked</label>';
		return $h . '</span>';
	}

	private static function tab_updates() {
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

		self::subnav( array( 'upd-core' => 'WordPress core', 'upd-plugins' => 'Plugins', 'upd-themes' => 'Themes' ) );
		echo '<div class="fwmss-pane" id="pane-upd-core" data-pane="upd-core"><div class="fwmss-box"><h2>WordPress core</h2><table class="fwmss-upd"><tr><td class="fwmss-upd-name"><strong>WordPress</strong><span class="fwmss-note">Version ' . esc_html( get_bloginfo( 'version' ) ) . '</span></td><td>' . wp_kses_post( $status( $avail['core'] ) ) . '</td><td class="fwmss-upd-seg">' . wp_kses( self::auto_btn( 'core', 'core', 'WordPress', $auto['core'], (bool) $o['core'] ) . self::seg( 'upd_core', (bool) $o['core'] ), $kses ) . '</td></tr></table>';
		echo '<p class="fwmss-note">Blocking core also stops security releases. Only block it for a short time, and keep plugins and themes up to date.</p>' . ( null === $auto['core'] ? '' : '<p class="fwmss-note">' . esc_html__( 'Auto-update On installs every new WordPress version. Off installs only small maintenance and security releases.', 'fwm-security-shield' ) . '</p>' ) . '</div></div>';

		echo '<div class="fwmss-pane" id="pane-upd-plugins" data-pane="upd-plugins"><div class="fwmss-box"><h2>Plugins</h2>';
		echo '<label class="fwmss-row"><span class="fwmss-switch"><input type="checkbox" name="upd_all_plugins" value="1"' . checked( (bool) $o['all_plugins'], true, false ) . '><i></i></span><span class="fwmss-row-t"><strong>Block updates for all plugins</strong><em>Overrides the choices below.</em></span></label>';
		if ( ! FWMSS_Updates::full_build() ) {
			echo '<p class="fwmss-note">Blocks plugins that update from WordPress.org. Premium plugins with their own updater (for example Elementor Pro) can still show updates.</p>';
		}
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

	public static function purge() {
		do_action( 'litespeed_purge_all' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- LiteSpeed Cache's own purge hook.
		if ( function_exists( 'rocket_clean_domain' ) ) { rocket_clean_domain(); }
		if ( function_exists( 'w3tc_flush_all' ) ) { w3tc_flush_all(); }
		if ( function_exists( 'wp_cache_clear_cache' ) ) { wp_cache_clear_cache(); }
	}

	/* ------------------------------------------------------------ UI helpers */

	private static function toggle( $key, $label, $help = '' ) {
		echo '<label class="fwmss-row"><span class="fwmss-switch"><input type="checkbox" name="' . esc_attr( $key ) . '" value="1"' . checked( (bool) FWMSS::opt( $key ), true, false ) . '><i></i></span><span class="fwmss-row-t"><strong>' . esc_html( $label ) . '</strong>' . ( $help ? '<em>' . wp_kses_post( $help ) . '</em>' : '' ) . '</span></label>';
	}

	private static function number( $key, $label, $min = 1 ) {
		echo '<label class="fwmss-num"><span>' . esc_html( $label ) . '</span><input type="number" min="' . (int) $min . '" name="' . esc_attr( $key ) . '" value="' . esc_attr( (string) FWMSS::opt( $key ) ) . '"></label>';
	}

	private static function open_form( $tab ) {
		echo '<form method="post" action="">';
		wp_nonce_field( 'fwmss_save', 'fwmss_nonce' );
		echo '<input type="hidden" name="fwmss_action" value="save"><input type="hidden" name="fwmss_tab" value="' . esc_attr( $tab ) . '">';
	}

	private static function close_form() {
		echo '<p class="fwmss-save"><button type="submit" class="button button-primary button-hero">Save changes</button></p></form>';
	}

	private static function badge( $on, $yes = 'On', $no = 'Off' ) {
		return '<span class="fwmss-badge ' . ( $on ? 'is-on' : 'is-off' ) . '">' . esc_html( $on ? $yes : $no ) . '</span>';
	}

	/* ------------------------------------------------------------ page */

	public static function page() {
		if ( ! current_user_can( 'manage_options' ) ) { return; }
		$tab = self::current_tab();
		echo '<div class="wrap fwmss"><div class="fwmss-head"><img class="fwmss-logo" src="' . esc_url( FWMSS_URL . 'assets/logo-badge.png?v=' . FWMSS_VER ) . '" width="56" height="56" alt=""><div><h1>FWM Security</h1><p>Malware scanner, firewall, login protection and WordPress hardening. By <a href="https://fixwpmalware.com/" target="_blank" rel="noopener">Fix WP Malware</a>.</p></div></div><hr class="wp-header-end">';

		$msg = isset( $_GET['fwmss_msg'] ) ? sanitize_key( wp_unslash( $_GET['fwmss_msg'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only picks which notice to show.
		$map = array( 'saved' => 'Settings saved.', 'partial' => 'Some settings need your attention.', 'quick' => 'Recommended security settings applied.', 'unlocked' => 'IP address unblocked.', 'cleared' => 'Log cleared.' );
		if ( isset( $map[ $msg ] ) ) {
			echo '<div class="notice ' . ( 'partial' === $msg ? 'notice-warning' : 'notice-success' ) . ' is-dismissible"><p>' . esc_html( $map[ $msg ] ) . '</p></div>';
		}
		$notes = get_transient( 'fwmss_notes_' . get_current_user_id() );
		if ( $notes ) {
			delete_transient( 'fwmss_notes_' . get_current_user_id() );
			foreach ( (array) $notes as $n ) { echo '<div class="notice notice-info"><p>' . wp_kses_post( $n ) . '</p></div>'; }
		}

		echo '<nav class="nav-tab-wrapper fwmss-tabs">';
		foreach ( self::$tabs as $k => $label ) {
			echo '<a href="' . esc_url( self::url( $k ) ) . '" class="nav-tab' . ( $k === $tab ? ' nav-tab-active' : '' ) . '">' . esc_html( $label ) . '</a>';
		}
		echo '</nav>';
		if ( 'scan' !== $tab && FWMSS_Scanner::allowed() ) {
			echo '<div class="fwmss-run" id="fwmss-run" hidden><div class="t"><b role="status"></b><span></span><div class="bar"><i></i></div></div><a class="button" href="' . esc_url( self::url( 'scan' ) ) . '"></a><button type="button" class="button is-stop">' . esc_html__( 'Stop scan', 'fwm-security-shield' ) . '</button></div>';
		}
		echo '<div class="fwmss-body">';
		call_user_func( array( __CLASS__, 'tab_' . $tab ) );
		echo '</div></div>';
	}

	private static function tab_overview() {
		$o      = FWMSS::all();
		$locks  = FWMSS_Limiter::locks();
		$server = isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : 'unknown';
		$items  = array(
			array( 'HTTPS', FWMSS_SSL::site_is_https() && 'off' !== FWMSS_SSL::redirect_mode(), FWMSS_SSL::site_is_https() ? ( 'off' !== FWMSS_SSL::redirect_mode() ? 'https with 301 redirect' : 'https, redirect is off' ) : 'Site still uses http://', 'ssl' ),
			array( 'Security headers', $o['hdr_enable'], FWMSS_Htaccess::headers_via_htaccess() ? 'Sent by the server (.htaccess)' : 'Sent by WordPress (PHP)', 'headers' ),
			array( 'Custom login URL', FWMSS_Login_URL::active(), FWMSS_Login_URL::active() ? '<code>' . esc_html( FWMSS_Login_URL::url() ) . '</code>' : 'wp-login.php is public', 'login' ),
			array( 'Google reCAPTCHA', FWMSS_Captcha::active(), FWMSS_Captcha::active() ? 'On the login forms' : 'Add your keys to turn it on', 'login' ),
			array( 'Login lockouts', $o['lim_enable'], sprintf( '%d / %d / %d min blocks', $o['lim_t1_minutes'], $o['lim_t2_minutes'], $o['lim_t3_minutes'] ) . ( $locks ? ' · ' . count( $locks ) . ' IP blocked now' : '' ), 'login' ),
			array( 'XML-RPC blocked', $o['h_xmlrpc'], 'Stops bulk password guessing', 'hardening' ),
			array( 'WordPress version hidden', $o['h_hide_version'], 'Generator tag removed', 'hardening' ),
			array( 'Usernames hidden', $o['h_rest_users'] && $o['h_author_scan'], 'REST user list and ?author= scans blocked', 'hardening' ),
			array( 'Sensitive files blocked', $o['h_block_files'], 'readme.html, license.txt, wp-config-sample.php', 'hardening' ),
		);
		$score = 0;
		foreach ( $items as $i ) { if ( $i[1] ) { $score++; } }

		echo '<div class="fwmss-hero"><div class="fwmss-ring" style="--p:' . (int) round( $score / count( $items ) * 100 ) . '"><b>' . (int) $score . '/' . count( $items ) . '</b><span>protections on</span></div><div><h2>Protection overview</h2><p>Turn on the recommended settings in one click. Your login URL and reCAPTCHA keys are not changed.</p>';
		echo '<form method="post" action="" style="display:inline">';
		wp_nonce_field( 'fwmss_save', 'fwmss_nonce' );
		echo '<input type="hidden" name="fwmss_action" value="quick"><button class="button button-primary button-large">Apply recommended settings</button></form> ';
		echo '<a class="button button-large" target="_blank" rel="noopener" href="' . esc_url( 'https://fixwpmalware.com/free-website-security-scan/?url=' . rawurlencode( home_url( '/' ) ) ) . '">Test this site with the free scanner</a></div></div>';

		echo '<div class="fwmss-grid">';
		foreach ( $items as $i ) {
			echo '<a class="fwmss-card" href="' . esc_url( self::url( $i[3] ) ) . '"><div class="fwmss-card-h"><strong>' . esc_html( $i[0] ) . '</strong>' . wp_kses_post( self::badge( $i[1] ) ) . '</div><p>' . wp_kses_post( $i[2] ) . '</p></a>';
		}
		echo '</div>';
		echo '<p class="fwmss-meta">Server: ' . esc_html( $server ) . ' · .htaccess: ' . ( FWMSS::is_apache_like() ? ( FWMSS_Htaccess::writable( FWMSS_Htaccess::root_file() ) ? 'writable' : 'not writable' ) : 'not used on this server' ) . ' · Your IP: ' . esc_html( FWMSS_Limiter::ip() ) . '</p>';
	}

	private static function tab_headers() {
		self::open_form( 'headers' );
		echo '<div class="fwmss-box"><h2>HTTP security headers</h2><p class="fwmss-intro">These headers tell browsers to protect your visitors. With all six on, the site gets an A+ header grade.</p>';
		self::toggle( 'hdr_enable', 'Send security headers', 'Master switch for the headers below.' );
		self::toggle( 'hdr_hsts', 'Strict-Transport-Security (HSTS)', 'Forces HTTPS. Only turn on when the whole site works on https://.' );
		echo '<div class="fwmss-sub">';
		self::number( 'hdr_hsts_age', 'max-age (seconds)', 0 );
		self::toggle( 'hdr_hsts_sub', 'includeSubDomains', 'Also forces HTTPS on every subdomain. Leave off unless all subdomains have SSL.' );
		echo '</div>';
		self::toggle( 'hdr_csp', 'Content-Security-Policy', 'The safe default below upgrades http:// files to https:// and stops other sites framing yours.' );
		echo '<div class="fwmss-sub"><label class="fwmss-text"><span>Policy</span><textarea name="hdr_csp_value" rows="2">' . esc_textarea( (string) FWMSS::opt( 'hdr_csp_value' ) ) . '</textarea></label></div>';
		self::toggle( 'hdr_xfo', 'X-Frame-Options: SAMEORIGIN', 'Stops clickjacking.' );
		self::toggle( 'hdr_nosniff', 'X-Content-Type-Options: nosniff', 'Stops browsers guessing file types.' );
		self::toggle( 'hdr_referrer', 'Referrer-Policy: strict-origin-when-cross-origin', 'Shares less of your URLs with other sites.' );
		self::toggle( 'hdr_permissions', 'Permissions-Policy', 'Turns off camera, microphone and location access.' );
		self::toggle( 'hdr_poweredby', 'Remove X-Powered-By', 'Hides the PHP version from attackers.' );
		$mode = FWMSS::opt( 'hdr_mode' );
		echo '<label class="fwmss-text"><span>Where to send headers from</span><select name="hdr_mode"><option value="auto"' . selected( $mode, 'auto', false ) . '>Automatic (.htaccess on Apache/LiteSpeed, so cached pages get them too)</option><option value="php"' . selected( $mode, 'php', false ) . '>WordPress only (PHP)</option></select></label>';
		echo '</div>';
		self::close_form();
	}

	private static function tab_login() {
		$slug = (string) FWMSS::opt( 'login_slug' );
		if ( '' === $slug ) { $slug = 'secure-' . strtolower( wp_generate_password( 6, false ) ); }
		self::subnav( array( 'loginurl' => 'Login URL', 'recaptcha' => 'reCAPTCHA', 'lockouts' => 'Login lockouts', 'twofa' => 'Two-factor (2FA)', 'blocked' => 'Blocked IPs' ) );
		self::open_form( 'login' );

		echo '<div class="fwmss-pane" id="pane-loginurl" data-pane="loginurl"><div class="fwmss-box"><h2>Custom login URL</h2><p class="fwmss-intro">Move the login page away from wp-login.php. You choose what visitors who are not logged in see at wp-login.php and /wp-admin/.</p>';
		self::toggle( 'login_url_enable', 'Use a custom login URL' );
		echo '<div class="fwmss-sub"><label class="fwmss-text"><span>Login address</span><span class="fwmss-prefix"><code>' . esc_html( trailingslashit( home_url() ) ) . '</code><input type="text" name="login_slug" value="' . esc_attr( $slug ) . '" pattern="[a-z0-9\-]+"></span></label>';
		$block = FWMSS::opt( 'login_block' );
		echo '<label class="fwmss-text"><span>When someone opens wp-login.php or /wp-admin/</span><select name="login_block" id="fwmss-block"><option value="404"' . selected( $block, '404', false ) . '>' . esc_html__( 'Show the 404 page', 'fwm-security-shield' ) . '</option><option value="page"' . selected( $block, 'page', false ) . '>' . esc_html__( 'Send them to a page I choose', 'fwm-security-shield' ) . '</option><option value="home"' . selected( $block, 'home', false ) . '>' . esc_html__( 'Send them to the home page', 'fwm-security-shield' ) . '</option></select></label>';
		echo '<p class="fwmss-note" data-block="404"' . ( '404' === $block ? '' : ' hidden' ) . '>' . esc_html__( 'Your site\'s own 404 page is found automatically, whether it comes from your theme, Elementor or another plugin.', 'fwm-security-shield' ) . '</p>';
		echo '<div class="fwmss-dest" data-block="page"' . ( 'page' === $block ? '' : ' hidden' ) . '><label class="fwmss-text"><span>' . esc_html__( 'Choose a page', 'fwm-security-shield' ) . '</span>';
		$pages = wp_dropdown_pages( array( 'name' => 'login_page', 'id' => 'fwmss-block-page', 'selected' => (int) FWMSS::opt( 'login_page' ), 'show_option_none' => esc_html__( 'Select a page', 'fwm-security-shield' ), 'option_none_value' => '0', 'echo' => 0 ) );
		echo $pages ? wp_kses( $pages, array( 'select' => array( 'name' => true, 'id' => true, 'class' => true ), 'option' => array( 'value' => true, 'selected' => true, 'class' => true ) ) ) : esc_html__( 'This site has no published pages yet.', 'fwm-security-shield' );
		echo '</label><p class="fwmss-note">' . esc_html__( 'Only published pages are listed. If this page is deleted later, visitors see the 404 page.', 'fwm-security-shield' ) . '</p></div>';
		if ( FWMSS_Login_URL::active() ) {
			echo '<p class="fwmss-callout">Current login URL: <a href="' . esc_url( FWMSS_Login_URL::url() ) . '"><strong>' . esc_html( FWMSS_Login_URL::url() ) . '</strong></a></p>';
		}
		echo '<p class="fwmss-note">Locked out? Add <code>define( \'FWMSS_DISABLE_LOGIN_URL\', true );</code> to wp-config.php, or rename this plugin\'s folder by FTP. The new address is also emailed to the site admin when you save.</p></div></div></div>';

		echo '<div class="fwmss-pane" id="pane-recaptcha" data-pane="recaptcha"><div class="fwmss-box"><h2>Google reCAPTCHA v2</h2><p class="fwmss-intro">Adds the "I\'m not a robot" box. Get free keys at <a href="https://www.google.com/recaptcha/admin/create" target="_blank" rel="noopener">google.com/recaptcha</a> (choose reCAPTCHA v2, "I\'m not a robot" checkbox, and add this domain).</p>';
		self::toggle( 'cap_enable', 'Use reCAPTCHA' );
		echo '<div class="fwmss-sub"><label class="fwmss-text"><span>Site key</span><input type="text" name="cap_site" value="' . esc_attr( (string) FWMSS::opt( 'cap_site' ) ) . '" autocomplete="off"></label>';
		echo '<label class="fwmss-text"><span>Secret key</span><input type="password" name="cap_secret" value="' . esc_attr( (string) FWMSS::opt( 'cap_secret' ) ) . '" autocomplete="new-password"></label>';
		self::toggle( 'cap_login', 'On the login form' );
		self::toggle( 'cap_lost', 'On the lost password form' );
		self::toggle( 'cap_register', 'On the registration form' );
		$names = 'Contact Form 7, WPForms, Fluent Forms, Forminator' . ( FWMSS::opt( 'cap_elementor' ) ? ', Elementor Pro Forms' : '' );
		/* translators: %s: names of form plugins. */
		self::toggle( 'cap_forms', sprintf( __( 'On contact forms (%s)', 'fwm-security-shield' ), $names ) );
		echo '<div class="fwmss-short"><strong>' . esc_html__( 'Or use the shortcode', 'fwm-security-shield' ) . '</strong><p>' . esc_html__( 'Paste it inside any form, exactly where you want the reCAPTCHA box to appear.', 'fwm-security-shield' ) . '</p>';
		echo '<div class="fwmss-short-r"><code>[fwm_recaptcha]</code><button type="button" class="button" id="fwmss-copy" data-copy="[fwm_recaptcha]" data-done="' . esc_attr__( 'Copied', 'fwm-security-shield' ) . '">' . esc_html__( 'Copy', 'fwm-security-shield' ) . '</button></div>';
		echo '<p class="dev">' . esc_html__( 'For custom coded forms, check the answer in PHP:', 'fwm-security-shield' ) . '</p><code class="line">if ( ! fwm_recaptcha_verify() ) { wp_die( \'Please confirm you are not a robot.\' ); }</code></div>';
		self::toggle( 'cap_comments', 'On the comment form (visitors who are not logged in)' );
		echo '<p class="fwmss-note">' . esc_html__( 'The same keys work everywhere. Contact forms get the box above their submit button, or where you place the shortcode.', 'fwm-security-shield' ) . '</p>';
		echo '</div></div></div>';

		echo '<div class="fwmss-pane" id="pane-lockouts" data-pane="lockouts"><div class="fwmss-box"><h2>Login lockouts</h2><p class="fwmss-intro">Each wrong password counts. When the limit is reached, that IP address is blocked, and every new block is longer.</p>';
		self::toggle( 'lim_enable', 'Limit wrong logins' );
		echo '<div class="fwmss-sub"><div class="fwmss-tiers">';
		foreach ( array( 1 => 'First block', 2 => 'Second block', 3 => 'Third block and after' ) as $n => $label ) {
			echo '<div class="fwmss-tier"><b>' . esc_html( $label ) . '</b>';
			self::number( 'lim_t' . $n . '_attempts', 'After wrong logins' );
			self::number( 'lim_t' . $n . '_minutes', 'Block for (minutes)' );
			echo '</div>';
		}
		echo '</div>';
		self::number( 'lim_reset_hours', 'Start again from the first block after (hours without a wrong login)' );
		self::toggle( 'lim_generic', 'Hide which part was wrong', 'Shows "The username or password is incorrect" so attackers cannot find real usernames.' );
		self::toggle( 'lim_notify', 'Email the admin when an IP is blocked for 60 minutes or more' );
		$src = FWMSS::opt( 'lim_ip_source' );
		echo '<label class="fwmss-text"><span>How to read the visitor IP</span><select name="lim_ip_source"><option value="remote"' . selected( $src, 'remote', false ) . '>REMOTE_ADDR (default, safest)</option><option value="cf"' . selected( $src, 'cf', false ) . '>Cloudflare (CF-Connecting-IP)</option><option value="xff"' . selected( $src, 'xff', false ) . '>Proxy / CDN (X-Forwarded-For)</option></select></label>';
		if ( 'cf' === $src && ! FWMSS::via_cloudflare() ) {
			echo '<p class="fwmss-warn">Your connection is not coming through Cloudflare, so the Cloudflare header is ignored and REMOTE_ADDR is used. This stops attackers from faking their IP.</p>';
		} elseif ( 'xff' === $src && ! FWMSS::via_private_proxy() ) {
			echo '<p class="fwmss-warn">No proxy was detected in front of this site, so X-Forwarded-For is ignored and REMOTE_ADDR is used. This stops attackers from faking their IP.</p>';
		}
		echo '<p class="fwmss-note">Your IP right now: <code>' . esc_html( FWMSS_Limiter::ip() ) . '</code>. If this shows your host\'s or CDN\'s address instead of yours, switch the option above.</p>';
		echo '<label class="fwmss-text"><span>Never block these IPs (one per line)</span><textarea name="lim_whitelist" rows="3">' . esc_textarea( (string) FWMSS::opt( 'lim_whitelist' ) ) . '</textarea></label>';
		echo '</div></div></div>';

		echo '<div class="fwmss-pane" id="pane-twofa" data-pane="twofa"><div class="fwmss-box"><h2>Two-factor login (2FA)</h2><p class="fwmss-intro">After the password, users also enter a 6-digit code from an authenticator app on their phone: Google Authenticator, Microsoft Authenticator, Authy or 2FAS. Free, works offline, and no outside service is used. Even with a stolen password, nobody can log in without the phone.</p>';
		self::toggle( 'tfa_enable', 'Turn on two-factor login', 'Each user sets it up on their own profile page (Users > Profile).' );
		echo '<div class="fwmss-sub"><p class="fwmss-text"><span>Require two-factor for these roles</span></p><div class="fwmss-roles">';
		$req = array_filter( explode( ',', (string) FWMSS::opt( 'tfa_roles' ) ) );
		foreach ( wp_roles()->get_names() as $role => $name ) {
			echo '<label class="fwmss-check"><input type="checkbox" name="tfa_roles[]" value="' . esc_attr( $role ) . '"' . checked( in_array( $role, $req, true ), true, false ) . '> ' . esc_html( translate_user_role( $name ) ) . '</label>';
		}
		echo '</div><p class="fwmss-note">Users with a required role who have not set it up yet are asked to scan the QR code at their next login. Others can turn it on from their profile.</p>';
		echo '<p><a class="button" href="' . esc_url( admin_url( 'profile.php#fwmss-2fa' ) ) . '">Set up two-factor for my account</a> <span class="fwmss-note">Status: ' . ( FWMSS_2FA::enabled_for( get_current_user_id() ) ? 'on' : 'off' ) . '</span></p>';
		echo '<p class="fwmss-note">Lost your phone and backup codes? Add <code>define( \'FWMSS_DISABLE_2FA\', true );</code> to wp-config.php, log in, and reset it on your profile. Admins can also reset two-factor for any user on that user\'s profile page.</p>';
		echo '</div></div></div>';
		self::close_form();
		echo '<div class="fwmss-pane" id="pane-blocked" data-pane="blocked" hidden>';
		self::tab_lockouts();
		echo '</div>';
	}

	private static function tab_firewall() {
		$o   = FWMSS::all();
		$me  = FWMSS_Limiter::ip();
		$cc  = FWMSS_Firewall::country( $me );
		$all = include FWMSS_DIR . 'includes/countries.php';
		$sel = FWMSS_Firewall::countries();
		$geo = FWMSS_Firewall::geo_status();
		self::subnav( array( 'fw-country' => 'Country block', 'fw-rules' => 'Request rules', 'fw-ips' => 'IP lists', 'fw-log' => 'Blocked log' ) );
		self::open_form( 'firewall' );
		echo '<div class="fwmss-box"><h2>Firewall</h2><p class="fwmss-intro">Blocks attacks before WordPress loads your theme and plugins. Logged-in administrators are never blocked by the request rules.</p>';
		self::toggle( 'fw_enable', 'Turn on the firewall' );
		echo '<label class="fwmss-text"><span>Message for blocked visitors</span><input type="text" name="fw_message" value="' . esc_attr( (string) $o['fw_message'] ) . '"></label></div>';

		echo '<div class="fwmss-pane" id="pane-fw-country" data-pane="fw-country"><div class="fwmss-box"><h2>Country blocking</h2>';
		self::toggle( 'geo_enable', 'Block by country' );
		echo '<div class="fwmss-sub">';
		echo '<label class="fwmss-text"><span>Where to block</span><select name="geo_scope"><option value="login"' . selected( $o['geo_scope'], 'login', false ) . '>Login page and XML-RPC only (safest)</option><option value="site"' . selected( $o['geo_scope'], 'site', false ) . '>The whole website</option></select></label>';
		echo '<p class="fwmss-note">Works with page caches (LiteSpeed, WP Super Cache and others): a visitor gets cached pages only after passing the country check once. Caches are cleared when you save.</p>';
		echo '<label class="fwmss-text"><span>Mode</span><select name="geo_mode"><option value="block"' . selected( $o['geo_mode'], 'block', false ) . '>Block the selected countries</option><option value="allow"' . selected( $o['geo_mode'], 'allow', false ) . '>Allow only the selected countries</option></select></label>';
		echo '<div class="fwmss-text"><span>Countries (' . count( $sel ) . ' selected)</span><div class="fwmss-cc"><input type="search" class="fwmss-cc-q" placeholder="Type a country..."><div class="fwmss-cc-list">';
		foreach ( $all as $code => $name ) {
			echo '<label data-n="' . esc_attr( strtolower( $name . ' ' . $code ) ) . '"><input type="checkbox" name="geo_countries[]" value="' . esc_attr( $code ) . '"' . checked( in_array( $code, $sel, true ), true, false ) . '> ' . esc_html( $name ) . ' <em>' . esc_html( $code ) . '</em></label>';
		}
		echo '</div></div></div>';
		echo '<label class="fwmss-text"><span>How to find the country</span><select name="geo_source"><option value="auto"' . selected( $o['geo_source'], 'auto', false ) . '>Auto (Cloudflare if present, otherwise the local database)</option><option value="cloudflare"' . selected( $o['geo_source'], 'cloudflare', false ) . '>Cloudflare only</option><option value="database"' . selected( $o['geo_source'], 'database', false ) . '>Local database only</option></select></label>';
		echo '<p class="fwmss-callout">' . ( FWMSS::via_cloudflare() ? '&#10003; Cloudflare detected. ' : 'Cloudflare not detected, the local database is used. ' ) . 'Your IP: <code>' . esc_html( $me ) . '</code> · Country: <strong>' . esc_html( '' === $cc ? 'unknown' : ( isset( $all[ $cc ] ) ? $all[ $cc ] . ' (' . $cc . ')' : $cc ) ) . '</strong></p>';
		self::toggle( 'geo_tor', 'Block Tor network visitors', 'Works with Cloudflare only.' );
		self::toggle( 'geo_unknown', 'Block visitors whose country is unknown' );
		self::toggle( 'geo_bots', 'Always allow Google, Bing and other search engine bots', 'Verified by DNS, so fake bots are not let through. Used when blocking the whole website.' );
		echo '<p class="fwmss-note">Safety lock: settings that would block your own country cannot be saved. Locked out anyway? Add <code>define( \'FWMSS_DISABLE_FIREWALL\', true );</code> to wp-config.php.</p></div></div>';
		echo '<div class="fwmss-box"><h2>Local country database</h2><p>' . ( $geo['installed'] ? '&#10003; Installed' . ( $geo['updated'] ? ', updated ' . esc_html( wp_date( 'M j, Y', $geo['updated'] ) ) : '' ) . ( defined( 'FWMSS_GEO_URL' ) ? '. It updates itself once a month.' : '. It is updated with new plugin versions.' ) : 'Not installed yet. It installs when you turn on country blocking, or click the button.' ) . '</p>';
		echo '<p class="fwmss-note">IP Geolocation by <a href="https://db-ip.com" target="_blank" rel="noopener">DB-IP</a> (free IP to Country Lite database, CC BY 4.0).</p></div></div>';

		echo '<div class="fwmss-pane" id="pane-fw-rules" data-pane="fw-rules"><div class="fwmss-box"><h2>Request rules</h2>';
		self::toggle( 'fw_rules', 'Block attack requests', 'SQL injection, script injection, file access and code injection attempts in the URL, plus probes for .env, .git and backup files.' );
		self::toggle( 'fw_bots', 'Block hacking tools and bad bots', 'sqlmap, WPScan, Nikto, Nuclei, masscan and other attack scanners.' );
		echo '</div></div>';

		echo '<div class="fwmss-pane" id="pane-fw-ips" data-pane="fw-ips"><div class="fwmss-box"><h2>IP lists</h2><p class="fwmss-intro">One IP address or range (like 203.0.113.0/24) per line.</p>';
		echo '<label class="fwmss-text"><span>Always block</span><textarea name="fw_block_ips" rows="5">' . esc_textarea( (string) $o['fw_block_ips'] ) . '</textarea></label>';
		echo '<label class="fwmss-text"><span>Always allow (skips every firewall check)</span><textarea name="fw_allow_ips" rows="5">' . esc_textarea( (string) $o['fw_allow_ips'] ) . '</textarea></label>';
		echo '<p class="fwmss-note">This server is always allowed, so WooCommerce and other background tasks keep working: <code>' . esc_html( implode( ', ', FWMSS_Firewall::server_ips() ) ) . '</code></p></div></div>';
		self::close_form();

		echo '<form method="post" action="" style="margin:-10px 0 18px">';
		wp_nonce_field( 'fwmss_save', 'fwmss_nonce' );
		echo '<input type="hidden" name="fwmss_action" value="geo_update"><button class="button">Update country database now</button></form>';

		$log = get_option( FWMSS_Firewall::LOG, array() );
		echo '<div class="fwmss-pane" id="pane-fw-log" data-pane="fw-log"><div class="fwmss-box"><h2>Blocked visitors</h2>';
		if ( ! $log ) {
			echo '<p>Nothing blocked yet.</p>';
		} else {
			$week = array_filter( (array) $log, function ( $e ) { return (int) $e['t'] > time() - WEEK_IN_SECONDS; } );
			$cnt  = array();
			foreach ( $week as $e ) { $k = '' !== $e['c'] ? $e['c'] : '?'; $cnt[ $k ] = isset( $cnt[ $k ] ) ? $cnt[ $k ] + 1 : 1; }
			arsort( $cnt );
			echo '<p><strong>' . count( $week ) . '</strong> blocked in the last 7 days from <strong>' . count( array_unique( wp_list_pluck( $week, 'ip' ) ) ) . '</strong> IP addresses.';
			if ( $cnt ) {
				$top = array();
				foreach ( array_slice( $cnt, 0, 5, true ) as $k => $n ) { $top[] = esc_html( $k ) . ' ' . (int) $n; }
				echo ' Top countries: ' . implode( ', ', $top ) . '.'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above.
			}
			echo '</p><table class="widefat striped"><thead><tr><th>Time</th><th>IP address</th><th>Country</th><th>Reason</th><th>Page</th></tr></thead><tbody>';
			foreach ( array_slice( (array) $log, 0, 100 ) as $e ) {
				echo '<tr><td>' . esc_html( wp_date( 'Y-m-d H:i', (int) $e['t'] ) ) . '</td><td><code>' . esc_html( $e['ip'] ) . '</code></td><td>' . esc_html( '' !== $e['c'] ? $e['c'] : '-' ) . '</td><td>' . esc_html( $e['r'] ) . '</td><td><code>' . esc_html( $e['u'] ) . '</code></td></tr>';
			}
			echo '</tbody></table><form method="post" action="" style="margin-top:12px">';
			wp_nonce_field( 'fwmss_save', 'fwmss_nonce' );
			echo '<input type="hidden" name="fwmss_action" value="fwlog_clear"><button class="button">Clear log</button></form>';
		}
		echo '</div></div>';
	}

	private static function tab_scan() {
		if ( FWMSS_Scanner::allowed() ) { FWMSS_Scanner::mark_seen(); }
		echo '<div class="fwmss-box fwmss-scan" id="fwmss-scan">';
		echo '<div class="fwmss-scan-top"><div class="fwmss-ring2" id="fwmss-ring"><svg viewBox="0 0 200 200"><defs><linearGradient id="fwmssg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#00a3a3"/><stop offset="1" stop-color="#2271b1"/></linearGradient></defs><circle class="bg" cx="100" cy="100" r="86"/><circle class="fg" id="fwmss-arc" cx="100" cy="100" r="86"/></svg><div class="fwmss-ring2-c"><b id="fwmss-pct">0%</b><span id="fwmss-sub">Ready</span></div><i class="d1"></i><i class="d2"></i><i class="d3"></i></div>';
		echo '<div class="fwmss-scan-side"><h2>Malware scan</h2><p class="fwmss-intro">Checks WordPress core and wordpress.org plugins against their official copies, scans themes, premium plugins and uploads for malware code, and checks every database table. It only reports. Nothing is changed or deleted.</p>';
		echo '<p><button type="button" class="button button-primary button-hero" id="fwmss-scan-go">Start scan</button><button type="button" class="button button-hero is-stop" id="fwmss-scan-stop" hidden>' . esc_html__( 'Stop scan', 'fwm-security-shield' ) . '</button></p><p class="fwmss-bgnote" id="fwmss-bgnote" hidden>' . esc_html__( 'You can open another tab or close this page. The scan keeps running.', 'fwm-security-shield' ) . '</p><p class="fwmss-note" id="fwmss-now"></p></div></div>';
		echo '<div class="fwmss-steps"><div data-s="core"><span></span><b>Core files</b><em>Official checksums</em></div><div data-s="plugins"><span></span><b>Plugins &amp; themes</b><em>Checksums and patterns</em></div><div data-s="uploads"><span></span><b>Uploads</b><em>Hidden PHP files</em></div><div data-s="db"><span></span><b>Database</b><em>All tables</em></div></div>';
		echo '<div id="fwmss-report"></div></div>';
	}

	private static function tab_ssl() {
		$o     = FWMSS::all();
		$home  = (string) get_option( 'home' );
		$host  = (string) wp_parse_url( $home, PHP_URL_HOST );
		$https = FWMSS_SSL::site_is_https();
		$base  = untrailingslashit( preg_replace( '#^https?://#', '', $home ) );

		echo '<div class="fwmss-box"><h2>One-click SSL fix</h2><p class="fwmss-intro">Moves the whole site to https: checks the certificate, updates every http:// link in the database, switches the site address, turns on the 301 redirect and fixes mixed content.</p>';
		echo '<table class="fwmss-status"><tr><th>Site address</th><td><code>' . esc_html( $home ) . '</code> ' . wp_kses_post( self::badge( $https, 'https', 'http' ) ) . '</td></tr>';
		$mode   = FWMSS_SSL::redirect_mode();
		$where  = array( 'php' => '301 PHP redirect', 'htaccess' => FWMSS_Htaccess::redirect_in_file() ? '301 .htaccess redirect' : '301 PHP redirect (.htaccess rule not found)' );
		echo '<tr><th>HTTPS redirect</th><td>' . wp_kses_post( self::badge( $https && 'off' !== $mode ) ) . ( 'off' !== $mode ? ' <span class="fwmss-note">' . esc_html( $where[ $mode ] ) . '</span>' : '' ) . '</td></tr>';
		echo '<tr><th>Mixed content fixer</th><td>' . wp_kses_post( self::badge( (bool) $o['ssl_mixed'] ) ) . '</td></tr>';
		$checker = add_query_arg( 'url', rawurlencode( 'https://' . $host ), 'https://fixwpmalware.com/ssl-certificate-checker/' );
		echo '<tr><th>Certificate</th><td><a class="button" href="' . esc_url( $checker ) . '" target="_blank" rel="noopener">Check SSL <span class="dashicons dashicons-external"></span></a> <span class="fwmss-note">Opens the free SSL certificate checker in a new tab.</span></td></tr></table>';
		if ( $https ) {
			echo '<p class="fwmss-callout">This site already uses https. You can still run the fix to update old http:// links and turn on the redirect.</p>';
		}
		echo '<label class="fwmss-row"><span class="fwmss-switch"><input type="checkbox" id="fwmss-fix-db" checked><i></i></span><span class="fwmss-row-t"><strong>Also replace http:// links in the database</strong><em>Changes <code>http://' . esc_html( $base ) . '</code> to <code>https://' . esc_html( $base ) . '</code> in posts, pages, page builder data, menus, widgets and theme settings. Make a backup first.</em></span></label>';
		echo '<p><button type="button" class="button button-primary button-hero" id="fwmss-ssl-fix" data-from="' . esc_attr( 'http://' . $base ) . '" data-to="' . esc_attr( 'https://' . $base ) . '">Fix SSL now</button></p>';
		echo '<div class="fwmss-log" id="fwmss-ssl-log" hidden></div></div>';

		self::open_form( 'ssl' );
		echo '<div class="fwmss-box"><h2>HTTPS settings</h2>';
		$can_ht = FWMSS::is_apache_like() && FWMSS_Htaccess::writable( FWMSS_Htaccess::root_file() );
		$opts   = array(
			'off'      => 'No redirect',
			'php'      => '301 PHP redirect',
			'htaccess' => '301 .htaccess redirect' . ( $can_ht ? '' : ' (not available on this server)' ),
		);
		echo '<div class="fwmss-row fwmss-select-row"><span class="fwmss-row-t"><strong>Redirect method</strong><em>';
		echo $https ? 'Sends every http:// visit to the same page on https://. <b>PHP redirect</b> works on every server and is the safe choice. <b>.htaccess redirect</b> is faster because it runs before WordPress loads, but only works on Apache and LiteSpeed servers.' : 'Works after the site address uses https://. Run the one-click fix above first.';
		echo '</em></span><select name="ssl_redirect" class="fwmss-select">';
		foreach ( $opts as $v => $label ) {
			echo '<option value="' . esc_attr( $v ) . '"' . selected( $mode, $v, false ) . disabled( 'htaccess' === $v && ! $can_ht && 'htaccess' !== $mode, true, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select></div>';
		self::toggle( 'ssl_mixed', 'Fix mixed content', 'Rewrites http:// links to your own site as https:// while pages load, so the padlock stays green even if old links are left in content or theme settings.' );
		self::toggle( 'ssl_proxy', 'Detect https behind a proxy, CDN or Cloudflare', 'Stops redirect loops when the server only sees http because a proxy handles SSL.' );
		echo '</div>';
		self::close_form();

		echo '<div class="fwmss-box"><h2>Update site address (URL)</h2><p class="fwmss-warn"><strong>Important:</strong> make a full backup of the database before replacing URLs.</p>';
		echo '<div class="fwmss-replace"><label class="fwmss-text"><span>Old URL</span><input type="url" id="fwmss-sr-from" placeholder="http://old.example.com" value="' . esc_attr( $https ? '' : 'http://' . $base ) . '"></label>';
		echo '<label class="fwmss-text"><span>New URL</span><input type="url" id="fwmss-sr-to" placeholder="https://new.example.com" value="' . esc_attr( $https ? '' : 'https://' . $base ) . '"></label>';
		echo '<label class="fwmss-check"><input type="checkbox" id="fwmss-sr-dry"> Test run first (count the links, change nothing)</label>';
		echo '<label class="fwmss-check"><input type="checkbox" id="fwmss-sr-guid" checked> Skip the GUID column (recommended)</label>';
		echo '<p><button type="button" class="button button-secondary button-large" id="fwmss-sr-run"><span class="dashicons dashicons-update"></span> Replace URL</button></p>';
		echo '<p class="fwmss-note">Enter the old and new address of this WordPress site to update every link in the database, posts, pages, page builder layouts, menus, widgets and theme and plugin settings. Serialized data and JSON are updated safely. Use it for a move to https or to a new domain.</p></div>';
		echo '<div class="fwmss-log" id="fwmss-sr-log" hidden></div></div>';
	}

	private static function tab_hardening() {
		self::open_form( 'hardening' );
		echo '<div class="fwmss-box"><h2>WordPress hardening</h2><p class="fwmss-intro">Each switch closes a common gap that scanners and attackers look for.</p>';
		self::toggle( 'h_xmlrpc', 'Block XML-RPC', 'Stops bulk password guessing and DDoS through xmlrpc.php. Turn off only if the site uses Jetpack or the WordPress mobile app.' );
		self::toggle( 'h_hide_version', 'Hide the WordPress version', 'Removes the generator tag and ?ver= numbers that show the core version.' );
		self::toggle( 'h_rest_users', 'Hide the user list from the REST API', 'Blocks /wp-json/wp/v2/users for visitors who are not logged in.' );
		self::toggle( 'h_author_scan', 'Block author scans', 'Stops ?author=1 from revealing login names.' );
		self::toggle( 'h_block_files', 'Block readme.html, license.txt and wp-config-sample.php', 'These files reveal that the site runs WordPress. Needs .htaccess (Apache/LiteSpeed).' );
		self::toggle( 'h_no_indexes', 'Turn off directory listing', 'Adds "Options -Indexes". A few hosts do not allow it, so check the site after saving.' );
		self::toggle( 'h_uploads_php', 'Block PHP files in the uploads folder', 'Hackers often upload backdoors to wp-content/uploads. This stops them from running.' );
		self::toggle( 'h_file_edit', 'Turn off the theme and plugin file editor', 'Removes Appearance → Theme File Editor and Plugins → Plugin File Editor.' );
		self::toggle( 'h_app_passwords', 'Turn off application passwords', 'Leave on if the site uses apps or services that log in with an application password.' );
		echo '</div>';
		self::close_form();
	}

	private static function tab_lockouts() {
		$locks = FWMSS_Limiter::locks();
		$log   = get_option( FWMSS_Limiter::LOG, array() );
		echo '<div class="fwmss-box"><h2>Blocked right now</h2>';
		if ( ! $locks ) {
			echo '<p>No IP addresses are blocked at the moment.</p>';
		} else {
			echo '<table class="widefat striped"><thead><tr><th>IP address</th><th>Blocked until</th><th></th></tr></thead><tbody>';
			foreach ( $locks as $ip => $until ) {
				echo '<tr><td><code>' . esc_html( $ip ) . '</code></td><td>' . esc_html( wp_date( 'Y-m-d H:i', (int) $until ) ) . '</td><td><form method="post" action="">';
				wp_nonce_field( 'fwmss_save', 'fwmss_nonce' );
				echo '<input type="hidden" name="fwmss_action" value="unlock"><input type="hidden" name="ip" value="' . esc_attr( $ip ) . '"><button class="button">Unblock</button></form></td></tr>';
			}
			echo '</tbody></table>';
		}
		echo '</div><div class="fwmss-box"><h2>Lockout history</h2>';
		if ( ! $log ) {
			echo '<p>Nothing yet.</p>';
		} else {
			echo '<table class="widefat striped"><thead><tr><th>Time</th><th>IP address</th><th>Username tried</th><th>Blocked for</th></tr></thead><tbody>';
			foreach ( array_slice( (array) $log, 0, 100 ) as $e ) {
				echo '<tr><td>' . esc_html( wp_date( 'Y-m-d H:i', (int) $e['t'] ) ) . '</td><td><code>' . esc_html( $e['ip'] ) . '</code></td><td>' . esc_html( $e['u'] ) . '</td><td>' . (int) $e['m'] . ' min</td></tr>';
			}
			echo '</tbody></table><form method="post" action="" style="margin-top:12px">';
			wp_nonce_field( 'fwmss_save', 'fwmss_nonce' );
			echo '<input type="hidden" name="fwmss_action" value="clearlog"><button class="button">Clear history</button></form>';
		}
		echo '</div>';
	}
}
