<?php
/**
 * Google reCAPTCHA v2 ("I'm not a robot") on login, lost password and register forms.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class FWMSS_Captcha {

	public static function active() {
		return FWMSS::opt( 'cap_enable' ) && '' !== trim( (string) FWMSS::opt( 'cap_site' ) ) && '' !== trim( (string) FWMSS::opt( 'cap_secret' ) );
	}

	public static function init() {
		if ( ! self::active() ) { return; }
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'assets' ) );
		if ( FWMSS::opt( 'cap_login' ) ) {
			add_action( 'login_form', array( __CLASS__, 'render' ) );
			add_filter( 'authenticate', array( __CLASS__, 'check_login' ), 25, 3 );
		}
		if ( FWMSS::opt( 'cap_lost' ) ) {
			add_action( 'lostpassword_form', array( __CLASS__, 'render' ) );
			add_action( 'lostpassword_post', array( __CLASS__, 'check_lost' ), 10, 1 );
		}
		if ( FWMSS::opt( 'cap_register' ) ) {
			add_action( 'register_form', array( __CLASS__, 'render' ) );
			add_filter( 'registration_errors', array( __CLASS__, 'check_register' ), 10, 1 );
		}
	}

	public static function assets() {
		wp_enqueue_script( 'fwmss-recaptcha', 'https://www.google.com/recaptcha/api.js', array(), null, true ); // phpcs:ignore WordPress.WP.EnqueuedResourceParameters
		wp_add_inline_style( 'login', '#login{width:352px}.fwmss-captcha{margin:4px 0 16px;min-height:78px}' );
	}

	public static function render() {
		echo '<div class="fwmss-captcha"><div class="g-recaptcha" data-sitekey="' . esc_attr( trim( (string) FWMSS::opt( 'cap_site' ) ) ) . '"></div></div>';
	}

	/** Only the real wp-login form is checked, so WooCommerce and app logins keep working. */
	private static function is_login_form_post() {
		global $pagenow;
		return 'wp-login.php' === $pagenow && 'POST' === ( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '' ) && isset( $_POST['log'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the WordPress login form has no nonce; reCAPTCHA is the check here.
	}

	public static function verify() {
		$token = isset( $_POST['g-recaptcha-response'] ) ? sanitize_text_field( wp_unslash( $_POST['g-recaptcha-response'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the WordPress login form has no nonce; reCAPTCHA is the check here.
		if ( '' === $token ) { return false; }
		$r = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', array(
			'timeout' => 10,
			'body'    => array(
				'secret'   => trim( (string) FWMSS::opt( 'cap_secret' ) ),
				'response' => $token,
				'remoteip' => FWMSS_Limiter::ip(),
			),
		) );
		if ( is_wp_error( $r ) ) {
			// Google could not be reached: do not lock the owner out.
			return true;
		}
		$j = json_decode( wp_remote_retrieve_body( $r ), true );
		return ! empty( $j['success'] );
	}

	private static function error() {
		return '<strong>Error:</strong> Please confirm you are not a robot.';
	}

	public static function check_login( $user, $username, $password ) {
		if ( ! self::is_login_form_post() ) { return $user; }
		if ( '' === (string) $username && '' === (string) $password ) { return $user; }
		if ( ! self::verify() ) { return new WP_Error( 'fwmss_captcha', self::error() ); }
		return $user;
	}

	public static function check_lost( $errors ) {
		if ( ! self::verify() ) { $errors->add( 'fwmss_captcha', self::error() ); }
	}

	public static function check_register( $errors ) {
		global $pagenow;
		if ( 'wp-login.php' === $pagenow && ! self::verify() ) { $errors->add( 'fwmss_captcha', self::error() ); }
		return $errors;
	}
}
