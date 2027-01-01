<?php
/**
 * Two-factor login with authenticator apps (TOTP, RFC 6238):
 * Google Authenticator, Microsoft Authenticator, Authy, 2FAS and others.
 * Everything runs on this site. No outside service is used.
 *
 * @package FWM_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Two-factor login.
 */
class FWMSS_2FA {

	const META_SECRET  = '_fwmss_2fa_secret';
	const META_PENDING = '_fwmss_2fa_pending';
	const META_BACKUP  = '_fwmss_2fa_backup';
	const META_LAST    = '_fwmss_2fa_last';
	const META_FAILS   = '_fwmss_2fa_fails';
	const USER_MAX     = 10; // Wrong codes per account before it is paused.
	const USER_PAUSE   = 15; // Minutes.
	const ACTION       = 'fwmss_2fa';
	const MAX_TRIES    = 5;

	/**
	 * Hooks.
	 */
	public static function init() {
		if ( defined( 'FWMSS_DISABLE_2FA' ) && FWMSS_DISABLE_2FA ) {
			return; // Emergency switch in wp-config.php.
		}
		add_action( 'show_user_profile', array( __CLASS__, 'profile_box' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'profile_box' ) );
		add_action( 'admin_init', array( __CLASS__, 'profile_actions' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'profile_assets' ) );
		if ( ! FWMSS::opt( 'tfa_enable' ) ) {
			return;
		}
		add_action( 'set_auth_cookie', array( __CLASS__, 'remember_session' ), 10, 6 );
		add_action( 'set_logged_in_cookie', array( __CLASS__, 'remember_session' ), 10, 6 );
		add_action( 'wp_login', array( __CLASS__, 'intercept' ), 1, 2 );
		add_action( 'login_form_' . self::ACTION, array( __CLASS__, 'login_step' ) );
		add_filter( 'wp_is_application_passwords_available_for_user', array( __CLASS__, 'app_passwords' ), 10, 2 );
		add_filter( 'wp_login_errors', array( __CLASS__, 'login_notices' ) );
		add_filter( 'authenticate', array( __CLASS__, 'block_xmlrpc' ), 100 );
	}

	/**
	 * XML-RPC logins have no second step, so they would skip two-factor. Refuse them
	 * for accounts that use (or must use) two-factor login.
	 *
	 * @param WP_User|WP_Error|null $user Result so far.
	 * @return WP_User|WP_Error|null
	 */
	public static function block_xmlrpc( $user ) {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && $user instanceof WP_User && ( self::enabled_for( $user->ID ) || self::required_for( $user ) ) ) {
			return new WP_Error( 'fwmss_2fa_xmlrpc', __( 'This account uses two-factor login, so XML-RPC logins are turned off for it.', 'fwm-security-shield' ) );
		}
		return $user;
	}

	/**
	 * Seconds this account is paused after too many wrong codes, or 0.
	 *
	 * @param int $user_id User ID.
	 * @return int
	 */
	private static function paused_for( $user_id ) {
		$f = get_user_meta( $user_id, self::META_FAILS, true );
		return ( is_array( $f ) && ! empty( $f['until'] ) && $f['until'] > time() ) ? (int) ( $f['until'] - time() ) : 0;
	}

	/**
	 * Count a wrong code for the account (stops guessing spread over many IPs).
	 *
	 * @param int $user_id User ID.
	 * @return bool True when the account is now paused.
	 */
	private static function count_user_failure( $user_id ) {
		$f = get_user_meta( $user_id, self::META_FAILS, true );
		$f = is_array( $f ) ? $f : array( 'n' => 0, 'until' => 0 );
		if ( ! empty( $f['until'] ) && $f['until'] <= time() ) {
			$f = array( 'n' => 0, 'until' => 0 );
		}
		++$f['n'];
		if ( $f['n'] >= self::USER_MAX ) {
			$f = array( 'n' => 0, 'until' => time() + self::USER_PAUSE * MINUTE_IN_SECONDS );
		}
		update_user_meta( $user_id, self::META_FAILS, $f );
		return ! empty( $f['until'] );
	}

	/**
	 * Messages on the normal login page after a failed second step.
	 *
	 * @param WP_Error $errors Errors.
	 * @return WP_Error
	 */
	public static function login_notices( $errors ) {
		$why = isset( $_GET['fwmss_2fa'] ) ? sanitize_key( wp_unslash( $_GET['fwmss_2fa'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only picks a message.
		if ( 'expired' === $why ) {
			$errors->add( 'fwmss_2fa', esc_html__( 'Your two-factor login timed out. Please log in again.', 'fwm-security-shield' ) );
		} elseif ( 'tries' === $why ) {
			$errors->add( 'fwmss_2fa', esc_html__( 'Too many wrong codes. Please log in again with your password.', 'fwm-security-shield' ) );
		} elseif ( 'paused' === $why ) {
			/* translators: %d: minutes. */
			$errors->add( 'fwmss_2fa', esc_html( sprintf( __( 'Too many wrong two-factor codes for this account. Two-factor login is paused for %d minutes.', 'fwm-security-shield' ), self::USER_PAUSE ) ) );
		}
		return $errors;
	}

	/**
	 * Cookie that holds the one-time login token.
	 *
	 * @param string $token Token, or empty to delete.
	 */
	private static function token_cookie( $token ) {
		$expire = '' === $token ? time() - HOUR_IN_SECONDS : time() + 10 * MINUTE_IN_SECONDS;
		setcookie( 'fwmss_2fa', $token, $expire, COOKIEPATH ? COOKIEPATH : '/', COOKIE_DOMAIN, is_ssl(), true );
		if ( SITECOOKIEPATH && SITECOOKIEPATH !== COOKIEPATH ) {
			setcookie( 'fwmss_2fa', $token, $expire, SITECOOKIEPATH, COOKIE_DOMAIN, is_ssl(), true );
		}
	}

	/* ------------------------------------------------------------ TOTP */

	/**
	 * New random secret (base32, 160 bits).
	 *
	 * @return string
	 */
	public static function new_secret() {
		return self::base32_encode( random_bytes( 20 ) );
	}

	/**
	 * Base32 encode.
	 *
	 * @param string $bin Binary string.
	 * @return string
	 */
	private static function base32_encode( $bin ) {
		$alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bits  = '';
		foreach ( str_split( $bin ) as $c ) {
			$bits .= str_pad( decbin( ord( $c ) ), 8, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$out .= $alpha[ bindec( str_pad( $chunk, 5, '0' ) ) ];
		}
		return $out;
	}

	/**
	 * Base32 decode.
	 *
	 * @param string $b32 Base32 text.
	 * @return string
	 */
	private static function base32_decode( $b32 ) {
		$alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$b32   = strtoupper( preg_replace( '/[^A-Za-z2-7]/', '', $b32 ) );
		$bits  = '';
		foreach ( str_split( $b32 ) as $c ) {
			$bits .= str_pad( decbin( strpos( $alpha, $c ) ), 5, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 8 ) as $byte ) {
			if ( 8 === strlen( $byte ) ) {
				$out .= chr( bindec( $byte ) );
			}
		}
		return $out;
	}

	/**
	 * 6-digit code for a time step.
	 *
	 * @param string $secret Base32 secret.
	 * @param int    $step   Time step (unix time / 30).
	 * @return string
	 */
	public static function code( $secret, $step ) {
		$key  = self::base32_decode( $secret );
		$msg  = pack( 'N*', 0 ) . pack( 'N*', $step );
		$hash = hash_hmac( 'sha1', $msg, $key, true );
		$off  = ord( substr( $hash, -1 ) ) & 0x0F;
		$num  = ( ( ord( $hash[ $off ] ) & 0x7F ) << 24 ) | ( ( ord( $hash[ $off + 1 ] ) & 0xFF ) << 16 ) | ( ( ord( $hash[ $off + 2 ] ) & 0xFF ) << 8 ) | ( ord( $hash[ $off + 3 ] ) & 0xFF );
		return str_pad( (string) ( $num % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Check a code. Allows one step of clock drift and refuses a code that was already used.
	 *
	 * @param string $secret  Base32 secret.
	 * @param string $code    Code typed by the user.
	 * @param int    $user_id User (0 while setting up).
	 * @return bool
	 */
	public static function verify( $secret, $code, $user_id = 0 ) {
		$code = preg_replace( '/\D/', '', (string) $code );
		if ( 6 !== strlen( $code ) || '' === $secret ) {
			return false;
		}
		$now  = (int) floor( time() / 30 );
		$last = $user_id ? (int) get_user_meta( $user_id, self::META_LAST, true ) : 0;
		for ( $i = -1; $i <= 1; $i++ ) {
			$step = $now + $i;
			if ( $step > $last && hash_equals( self::code( $secret, $step ), $code ) ) {
				if ( $user_id ) {
					update_user_meta( $user_id, self::META_LAST, $step );
				}
				return true;
			}
		}
		return false;
	}

	/**
	 * Address the authenticator app reads from the QR code.
	 *
	 * @param WP_User $user   User.
	 * @param string  $secret Secret.
	 * @return string
	 */
	public static function otpauth( $user, $secret ) {
		$issuer = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		if ( '' === trim( $issuer ) ) {
			$issuer = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		}
		$label = rawurlencode( $issuer ) . ':' . rawurlencode( $user->user_login );
		return 'otpauth://totp/' . $label . '?secret=' . $secret . '&issuer=' . rawurlencode( $issuer ) . '&digits=6&period=30';
	}

	/* ------------------------------------------------------------ User state */

	/**
	 * Has this user turned on two-factor login?
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public static function enabled_for( $user_id ) {
		return '' !== (string) get_user_meta( $user_id, self::META_SECRET, true );
	}

	/**
	 * Must this user use two-factor login (by role)?
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public static function required_for( $user ) {
		$roles = array_filter( array_map( 'trim', explode( ',', (string) FWMSS::opt( 'tfa_roles' ) ) ) );
		return (bool) array_intersect( $roles, (array) $user->roles );
	}

	/**
	 * Make 10 backup codes, store their hashes, return the plain codes once.
	 *
	 * @param int $user_id User ID.
	 * @return string[]
	 */
	public static function new_backup_codes( $user_id ) {
		$plain  = array();
		$hashes = array();
		for ( $i = 0; $i < 10; $i++ ) {
			$c        = strtolower( substr( self::base32_encode( random_bytes( 6 ) ), 0, 8 ) );
			$plain[]  = substr( $c, 0, 4 ) . '-' . substr( $c, 4 );
			$hashes[] = wp_hash_password( $c );
		}
		update_user_meta( $user_id, self::META_BACKUP, $hashes );
		return $plain;
	}

	/**
	 * Use a backup code (each works once).
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Code typed.
	 * @return bool
	 */
	public static function use_backup( $user_id, $code ) {
		$code   = strtolower( preg_replace( '/[^A-Za-z0-9]/', '', (string) $code ) );
		$hashes = get_user_meta( $user_id, self::META_BACKUP, true );
		if ( 8 !== strlen( $code ) || ! is_array( $hashes ) ) {
			return false;
		}
		foreach ( $hashes as $i => $h ) {
			if ( wp_check_password( $code, $h ) ) {
				unset( $hashes[ $i ] );
				update_user_meta( $user_id, self::META_BACKUP, array_values( $hashes ) );
				return true;
			}
		}
		return false;
	}

	/**
	 * Turn two-factor off for a user.
	 *
	 * @param int $user_id User ID.
	 */
	public static function disable_for( $user_id ) {
		foreach ( array( self::META_SECRET, self::META_PENDING, self::META_BACKUP, self::META_LAST, self::META_FAILS ) as $k ) {
			delete_user_meta( $user_id, $k );
		}
	}

	/**
	 * Application passwords skip the second step, so turn them off for users with 2FA.
	 *
	 * @param bool    $available Current value.
	 * @param WP_User $user      User.
	 * @return bool
	 */
	public static function app_passwords( $available, $user ) {
		return ( $user instanceof WP_User && self::enabled_for( $user->ID ) ) ? false : $available;
	}

	/* ------------------------------------------------------------ Login flow */

	/**
	 * Sessions that WordPress opened in this request.
	 *
	 * @var string[]
	 */
	private static $sessions = array();

	/**
	 * Note the session of every login cookie that is made in this request.
	 *
	 * @param string $cookie     Cookie value.
	 * @param int    $expire     Cookie end.
	 * @param int    $expiration Login end.
	 * @param int    $user_id    User ID.
	 * @param string $scheme     Cookie type.
	 * @param string $token      Session token.
	 */
	public static function remember_session( $cookie, $expire, $expiration, $user_id, $scheme, $token = '' ) {
		if ( '' !== (string) $token ) {
			self::$sessions[] = (string) $token;
		}
	}

	/**
	 * Undo the login that WordPress just did. Its cookies are already part of this response, so
	 * clearing them is not enough: the session itself must end, or the cookies would still work.
	 *
	 * @param int $user_id User ID.
	 */
	private static function undo_login( $user_id ) {
		$manager = WP_Session_Tokens::get_instance( $user_id );
		foreach ( array_unique( self::$sessions ) as $token ) {
			$manager->destroy( $token );
		}
		self::$sessions = array();
		wp_clear_auth_cookie();
		wp_set_current_user( 0 );
	}

	/**
	 * After the password is right: hold the login and ask for the code.
	 *
	 * @param string  $login User login.
	 * @param WP_User $user  User.
	 */
	public static function intercept( $login, $user ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return;
		}
		$setup = ! self::enabled_for( $user->ID );
		if ( $setup && ! self::required_for( $user ) ) {
			return; // Not turned on for this user, and not required.
		}
		self::undo_login( $user->ID );

		if ( wp_doing_ajax() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) ) {
			// Pop-up and app logins cannot show the second step, so they must not skip it.
			wp_send_json_error( array( 'message' => __( 'This account uses two-factor login. Please log in on the normal login page.', 'fwm-security-shield' ) ), 403 );
		}

		if ( ! $setup && self::paused_for( $user->ID ) ) {
			wp_safe_redirect( add_query_arg( 'fwmss_2fa', 'paused', wp_login_url() ) );
			exit;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- the login form has no nonce; the password was just checked.
		$redirect = isset( $_REQUEST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : admin_url();
		$remember = ! empty( $_POST['rememberme'] );
		// phpcs:enable
		$token = wp_generate_password( 40, false );
		set_transient(
			'fwmss_2fa_' . hash( 'sha256', $token ),
			array(
				'user'     => $user->ID,
				'redirect' => $redirect,
				'remember' => $remember,
				'tries'    => 0,
			),
			10 * MINUTE_IN_SECONDS
		);
		if ( $setup && '' === (string) get_user_meta( $user->ID, self::META_PENDING, true ) ) {
			update_user_meta( $user->ID, self::META_PENDING, self::new_secret() );
		}
		self::token_cookie( $token );
		// Works for every login form (wp-login.php, WooCommerce My Account, custom forms).
		wp_safe_redirect( site_url( 'wp-login.php?action=' . self::ACTION, 'login' ) );
		exit;
	}

	/**
	 * Handle the code form.
	 */
	public static function login_step() {
		$token = isset( $_COOKIE['fwmss_2fa'] ) ? sanitize_text_field( wp_unslash( $_COOKIE['fwmss_2fa'] ) ) : '';
		$posted = isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'];
		if ( $posted && ( ! isset( $_POST['fwmss_2fa_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['fwmss_2fa_nonce'] ) ), self::ACTION . '_' . hash( 'sha256', $token ) ) ) ) {
			wp_safe_redirect( add_query_arg( 'fwmss_2fa', 'expired', wp_login_url() ) );
			exit;
		}
		$code   = isset( $_POST['fwmss_code'] ) ? sanitize_text_field( wp_unslash( $_POST['fwmss_code'] ) ) : '';
		$done   = ! empty( $_POST['fwmss_done'] );
		$key = 'fwmss_2fa_' . hash( 'sha256', $token );
		$t   = '' !== $token ? get_transient( $key ) : false;
		if ( ! is_array( $t ) ) {
			wp_safe_redirect( add_query_arg( 'fwmss_2fa', 'expired', wp_login_url() ) );
			exit;
		}
		$user = get_user_by( 'id', (int) $t['user'] );
		if ( ! $user ) {
			delete_transient( $key );
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		// Backup codes were shown after setup: finish the login.
		if ( $done && ! empty( $t['verified'] ) ) {
			self::finish( $user, $t, $key );
		}

		$setup = ! self::enabled_for( $user->ID );
		if ( ! $setup && self::paused_for( $user->ID ) ) {
			delete_transient( $key );
			self::token_cookie( '' );
			wp_safe_redirect( add_query_arg( 'fwmss_2fa', 'paused', wp_login_url() ) );
			exit;
		}
		if ( ! $posted ) {
			self::render( $user, $token, $setup ? 'setup' : 'code', '' );
			exit;
		}
		$ok    = false;
		if ( $setup ) {
			$pending = (string) get_user_meta( $user->ID, self::META_PENDING, true );
			if ( self::verify( $pending, $code ) ) {
				update_user_meta( $user->ID, self::META_SECRET, $pending );
				delete_user_meta( $user->ID, self::META_PENDING );
				$codes         = self::new_backup_codes( $user->ID );
				$t['verified'] = true;
				set_transient( $key, $t, 10 * MINUTE_IN_SECONDS );
				self::render( $user, $token, 'backup', '', $codes );
				exit;
			}
		} else {
			$ok = self::verify( (string) get_user_meta( $user->ID, self::META_SECRET, true ), $code, $user->ID ) || self::use_backup( $user->ID, $code );
		}
		if ( $ok ) {
			delete_user_meta( $user->ID, self::META_FAILS );
			self::finish( $user, $t, $key );
		}

		// Wrong code: counts toward the IP lockout and the per-account pause.
		$ip_locked   = FWMSS_Limiter::count_failure( $user->user_login );
		$user_paused = ! $setup && self::count_user_failure( $user->ID );
		if ( $ip_locked || $user_paused ) {
			delete_transient( $key );
			self::token_cookie( '' );
			wp_safe_redirect( add_query_arg( 'fwmss_2fa', $user_paused ? 'paused' : 'tries', wp_login_url() ) );
			exit;
		}

		++$t['tries'];
		if ( $t['tries'] >= self::MAX_TRIES ) {
			delete_transient( $key );
			self::token_cookie( '' );
			wp_safe_redirect( add_query_arg( 'fwmss_2fa', 'tries', wp_login_url() ) );
			exit;
		}
		set_transient( $key, $t, 10 * MINUTE_IN_SECONDS );
		$left = self::MAX_TRIES - $t['tries'];
		/* translators: %d: tries left. */
		$err = sprintf( _n( 'That code is not right. %d try left.', 'That code is not right. %d tries left.', $left, 'fwm-security-shield' ), $left );
		self::render( $user, $token, $setup ? 'setup' : 'code', $err );
		exit;
	}

	/**
	 * Log the user in and go on.
	 *
	 * @param WP_User $user User.
	 * @param array   $t    Token data.
	 * @param string  $key  Transient key.
	 */
	private static function finish( $user, $t, $key ) {
		if ( FWMSS_Limiter::locked_for() ) {
			delete_transient( $key );
			self::token_cookie( '' );
			wp_safe_redirect( add_query_arg( 'fwmss_2fa', 'tries', wp_login_url() ) );
			exit;
		}
		delete_transient( $key );
		self::token_cookie( '' );
		wp_set_auth_cookie( $user->ID, ! empty( $t['remember'] ) );
		wp_set_current_user( $user->ID );
		$to = apply_filters( 'login_redirect', $t['redirect'] ? $t['redirect'] : admin_url(), $t['redirect'], $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core filter.
		wp_safe_redirect( $to ? $to : admin_url() );
		exit;
	}

	/**
	 * Second login screen.
	 *
	 * @param WP_User  $user  User.
	 * @param string   $token Login token.
	 * @param string   $mode  code | setup | backup.
	 * @param string   $error Error text.
	 * @param string[] $codes Backup codes (backup mode).
	 */
	private static function render( $user, $token, $mode, $error, $codes = array() ) {
		if ( ! function_exists( 'login_header' ) ) {
			wp_die( esc_html__( 'Please log in again.', 'fwm-security-shield' ) );
		}
		if ( 'setup' === $mode ) {
			wp_enqueue_script( 'fwmss-qrcode', FWMSS_URL . 'assets/qrcode.js', array(), '2.0.4', true );
			wp_add_inline_script( 'fwmss-qrcode', 'document.querySelectorAll(".fwmss-qr").forEach(function(b){var q=qrcode(0,"M");q.addData(b.getAttribute("data-otpauth"));q.make();b.innerHTML=q.createSvgTag(5,2);});' );
		}
		wp_enqueue_style( 'fwmss-login', FWMSS_URL . 'assets/login.css', array(), FWMSS_VER );
		$errors = new WP_Error();
		if ( '' !== $error ) {
			$errors->add( 'fwmss_2fa', esc_html( $error ) );
		}
		login_header( __( 'Two-factor login', 'fwm-security-shield' ), '', $errors );
		$action = esc_url( site_url( 'wp-login.php?action=' . self::ACTION, 'login_post' ) );
		echo '<form name="fwmss2fa" id="loginform" class="fwmss-2fa" action="' . $action . '" method="post" autocomplete="off">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above.

		wp_nonce_field( self::ACTION . '_' . hash( 'sha256', $token ), 'fwmss_2fa_nonce', false );

		if ( 'backup' === $mode ) {
			echo '<h2>' . esc_html__( 'Save your backup codes', 'fwm-security-shield' ) . '</h2>';
			echo '<p>' . esc_html__( 'Two-factor login is on. If you lose your phone, each of these codes lets you log in once. Save them somewhere safe now: they are shown only this time.', 'fwm-security-shield' ) . '</p>';
			echo '<ul class="fwmss-codes">';
			foreach ( $codes as $c ) {
				echo '<li><code>' . esc_html( $c ) . '</code></li>';
			}
			echo '</ul><input type="hidden" name="fwmss_done" value="1">';
			echo '<p class="submit"><input type="submit" class="button button-primary button-large" value="' . esc_attr__( 'I saved them, continue', 'fwm-security-shield' ) . '"></p></form>';
		} else {
			if ( 'setup' === $mode ) {
				$secret = (string) get_user_meta( $user->ID, self::META_PENDING, true );
				echo '<h2>' . esc_html__( 'Set up two-factor login', 'fwm-security-shield' ) . '</h2>';
				echo '<p>' . esc_html__( 'This site requires two-factor login for your account. Scan the QR code with Google Authenticator or another authenticator app, then enter the 6-digit code it shows.', 'fwm-security-shield' ) . '</p>';
				echo '<div class="fwmss-qr" data-otpauth="' . esc_attr( self::otpauth( $user, $secret ) ) . '"></div>';
				echo '<p class="fwmss-secret">' . esc_html__( 'Cannot scan? Enter this key in the app:', 'fwm-security-shield' ) . '<br><code>' . esc_html( trim( chunk_split( $secret, 4, ' ' ) ) ) . '</code></p>';
			} else {
				echo '<p>' . esc_html__( 'Open your authenticator app and enter the 6-digit code for this site. You can also use one of your backup codes.', 'fwm-security-shield' ) . '</p>';
			}
			echo '<p><label for="fwmss_code">' . esc_html__( 'Authentication code', 'fwm-security-shield' ) . '</label>';
			echo '<input type="text" name="fwmss_code" id="fwmss_code" class="input" inputmode="numeric" autocomplete="one-time-code" placeholder="123 456" autofocus required></p>';
			echo '<p class="submit"><input type="submit" class="button button-primary button-large" value="' . esc_attr( 'setup' === $mode ? __( 'Turn on and log in', 'fwm-security-shield' ) : __( 'Log in', 'fwm-security-shield' ) ) . '"></p></form>';
		}
		login_footer( 'fwmss_code' );
	}

	/* ------------------------------------------------------------ Profile */

	/**
	 * Two-factor box on the profile screen.
	 *
	 * @param WP_User $user User being edited.
	 */
	public static function profile_box( $user ) {
		$own = get_current_user_id() === $user->ID;
		if ( ! $own && ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}
		echo '<h2 id="fwmss-2fa">' . esc_html__( 'Two-factor login', 'fwm-security-shield' ) . '</h2><table class="form-table" role="presentation"><tr><th>' . esc_html__( 'Authenticator app', 'fwm-security-shield' ) . '</th><td>';
		if ( ! FWMSS::opt( 'tfa_enable' ) ) {
			echo '<p class="description">' . esc_html__( 'Two-factor login is turned off for this site.', 'fwm-security-shield' );
			if ( current_user_can( 'manage_options' ) ) {
				echo ' <a href="' . esc_url( admin_url( 'admin.php?page=fwm-security-shield&tab=login#twofa' ) ) . '">' . esc_html__( 'Turn it on in FWM Security.', 'fwm-security-shield' ) . '</a>';
			}
			echo '</p></td></tr></table>';
			return;
		}
		$nonce = wp_create_nonce( 'fwmss_2fa_' . $user->ID );
		if ( self::enabled_for( $user->ID ) ) {
			$left = get_user_meta( $user->ID, self::META_BACKUP, true );
			echo '<p><span class="fwmss-2fa-on">' . esc_html__( 'On', 'fwm-security-shield' ) . '</span> ' . esc_html__( 'A code from the authenticator app is needed at every login.', 'fwm-security-shield' ) . '</p>';
			/* translators: %d: backup codes left. */
			echo '<p class="description">' . esc_html( sprintf( __( 'Backup codes left: %d', 'fwm-security-shield' ), is_array( $left ) ? count( $left ) : 0 ) ) . '</p><p>';
			if ( $own ) {
				echo '<button type="submit" class="button" name="fwmss_2fa_do" value="backup">' . esc_html__( 'Make new backup codes', 'fwm-security-shield' ) . '</button> ';
			}
			echo '<button type="submit" class="button" name="fwmss_2fa_do" value="off">' . esc_html( $own ? __( 'Turn off two-factor login', 'fwm-security-shield' ) : __( 'Reset two-factor for this user', 'fwm-security-shield' ) ) . '</button></p>';
			$codes = get_transient( 'fwmss_2fa_codes_' . $user->ID );
			if ( $own && is_array( $codes ) ) {
				delete_transient( 'fwmss_2fa_codes_' . $user->ID );
				echo '<div class="notice notice-warning inline"><p><strong>' . esc_html__( 'Your backup codes. Save them now, they are shown only once:', 'fwm-security-shield' ) . '</strong></p><p><code>' . implode( '</code> <code>', array_map( 'esc_html', $codes ) ) . '</code></p></div>';
			}
		} elseif ( $own ) {
			$secret = (string) get_user_meta( $user->ID, self::META_PENDING, true );
			if ( '' === $secret ) {
				$secret = self::new_secret();
				update_user_meta( $user->ID, self::META_PENDING, $secret );
			}
			echo '<p>' . esc_html__( '1. Install Google Authenticator (or Microsoft Authenticator, Authy, 2FAS) on your phone.', 'fwm-security-shield' ) . '<br>' . esc_html__( '2. Scan this QR code in the app.', 'fwm-security-shield' ) . '<br>' . esc_html__( '3. Enter the 6-digit code the app shows and click "Turn on".', 'fwm-security-shield' ) . '</p>';
			echo '<div class="fwmss-qr" data-otpauth="' . esc_attr( self::otpauth( $user, $secret ) ) . '"></div>';
			echo '<p class="description">' . esc_html__( 'Cannot scan? Enter this key in the app:', 'fwm-security-shield' ) . ' <code>' . esc_html( trim( chunk_split( $secret, 4, ' ' ) ) ) . '</code></p>';
			echo '<p><input type="text" name="fwmss_2fa_code" inputmode="numeric" autocomplete="one-time-code" placeholder="123 456" class="regular-text" style="max-width:160px"> <button type="submit" class="button button-primary" name="fwmss_2fa_do" value="on">' . esc_html__( 'Turn on', 'fwm-security-shield' ) . '</button></p>';
		} else {
			echo '<p class="description">' . esc_html__( 'Off. Only this user can set it up, from their own profile.', 'fwm-security-shield' ) . '</p>';
		}
		echo '<input type="hidden" name="fwmss_2fa_nonce" value="' . esc_attr( $nonce ) . '"><input type="hidden" name="fwmss_2fa_user" value="' . esc_attr( (string) $user->ID ) . '">';
		$msg = get_transient( 'fwmss_2fa_msg_' . get_current_user_id() );
		if ( $msg ) {
			delete_transient( 'fwmss_2fa_msg_' . get_current_user_id() );
			echo '<p class="fwmss-2fa-msg">' . esc_html( $msg ) . '</p>';
		}
		echo '</td></tr></table>';
	}

	/**
	 * Buttons in the profile box (they post the profile form).
	 */
	public static function profile_actions() {
		if ( empty( $_POST['fwmss_2fa_do'] ) || empty( $_POST['fwmss_2fa_user'] ) ) {
			return;
		}
		$uid = absint( $_POST['fwmss_2fa_user'] );
		if ( ! isset( $_POST['fwmss_2fa_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['fwmss_2fa_nonce'] ) ), 'fwmss_2fa_' . $uid ) ) {
			return;
		}
		$own = get_current_user_id() === $uid;
		if ( ! $own && ! current_user_can( 'edit_user', $uid ) ) {
			return;
		}
		$do  = sanitize_key( wp_unslash( $_POST['fwmss_2fa_do'] ) );
		$msg = '';
		if ( 'on' === $do && $own ) {
			$code    = isset( $_POST['fwmss_2fa_code'] ) ? sanitize_text_field( wp_unslash( $_POST['fwmss_2fa_code'] ) ) : '';
			$pending = (string) get_user_meta( $uid, self::META_PENDING, true );
			if ( self::verify( $pending, $code ) ) {
				update_user_meta( $uid, self::META_SECRET, $pending );
				delete_user_meta( $uid, self::META_PENDING );
				set_transient( 'fwmss_2fa_codes_' . $uid, self::new_backup_codes( $uid ), 5 * MINUTE_IN_SECONDS );
				// Log out every other session, so nobody stays logged in without the code.
				WP_Session_Tokens::get_instance( $uid )->destroy_others( wp_get_session_token() );
				$msg = __( 'Two-factor login is on. Your other sessions were logged out.', 'fwm-security-shield' );
			} else {
				$msg = __( 'That code is not right. Check the time on your phone and try again.', 'fwm-security-shield' );
			}
		} elseif ( 'backup' === $do && $own && self::enabled_for( $uid ) ) {
			set_transient( 'fwmss_2fa_codes_' . $uid, self::new_backup_codes( $uid ), 5 * MINUTE_IN_SECONDS );
			$msg = __( 'New backup codes made. The old ones no longer work.', 'fwm-security-shield' );
		} elseif ( 'off' === $do ) {
			self::disable_for( $uid );
			$msg = $own ? __( 'Two-factor login is off.', 'fwm-security-shield' ) : __( 'Two-factor login was reset for this user.', 'fwm-security-shield' );
		}
		set_transient( 'fwmss_2fa_msg_' . get_current_user_id(), $msg, MINUTE_IN_SECONDS );
		$back = $own ? admin_url( 'profile.php' ) : add_query_arg( 'user_id', $uid, admin_url( 'user-edit.php' ) );
		wp_safe_redirect( $back . '#fwmss-2fa' );
		exit;
	}

	/**
	 * QR library on the profile screens.
	 *
	 * @param string $hook Screen.
	 */
	public static function profile_assets( $hook ) {
		if ( ! in_array( $hook, array( 'profile.php', 'user-edit.php' ), true ) || ! FWMSS::opt( 'tfa_enable' ) ) {
			return;
		}
		wp_enqueue_script( 'fwmss-qrcode', FWMSS_URL . 'assets/qrcode.js', array(), '2.0.4', true );
		wp_add_inline_script( 'fwmss-qrcode', 'document.querySelectorAll(".fwmss-qr").forEach(function(b){var q=qrcode(0,"M");q.addData(b.getAttribute("data-otpauth"));q.make();b.innerHTML=q.createSvgTag(5,2);});' );
		wp_add_inline_style( 'common', '.fwmss-qr svg{width:200px;height:200px;background:#fff;border:1px solid #dcdcde;border-radius:6px}.fwmss-2fa-on{background:#22a565;color:#fff;border-radius:20px;padding:2px 10px;font-weight:600}.fwmss-2fa-msg{font-weight:600;color:#1d6b3f}' );
	}
}
