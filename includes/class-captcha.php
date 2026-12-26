<?php
/**
 * Google reCAPTCHA v2 ("I'm not a robot") on login, lost password, register, contact and comment forms.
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
		if ( FWMSS::opt( 'cap_forms' ) ) {
			// Contact Form 7.
			add_filter( 'wpcf7_form_elements', array( __CLASS__, 'cf7_field' ) );
			add_filter( 'wpcf7_spam', array( __CLASS__, 'cf7_check' ), 9 );
			// WPForms.
			add_action( 'wpforms_display_submit_before', array( __CLASS__, 'render_front' ) );
			add_action( 'wpforms_process', array( __CLASS__, 'wpforms_check' ), 10, 3 );
			// Elementor Pro Forms.
			add_filter( 'elementor/widget/render_content', array( __CLASS__, 'elementor_field' ), 10, 2 );
			add_action( 'elementor_pro/forms/validation', array( __CLASS__, 'elementor_check' ), 10, 2 );
		}
		if ( FWMSS::opt( 'cap_comments' ) ) {
			add_action( 'comment_form_after_fields', array( __CLASS__, 'render_front' ) );
			add_filter( 'preprocess_comment', array( __CLASS__, 'comment_check' ), 1 );
		}
	}

	/* ---------- front-end forms ---------- */

	private static $front = false;

	/** Loads the Google script once, plus a reset after AJAX form submits. */
	private static function front_assets() {
		if ( self::$front ) { return; }
		self::$front = true;
		wp_enqueue_script( 'fwmss-recaptcha', 'https://www.google.com/recaptcha/api.js', array(), null, true ); // phpcs:ignore WordPress.WP.EnqueuedResourceParameters
		wp_add_inline_script( 'fwmss-recaptcha', "(function(){function r(){if(window.grecaptcha&&grecaptcha.reset){document.querySelectorAll('.fwmss-captcha .g-recaptcha').forEach(function(el,i){try{grecaptcha.reset(i);}catch(e){}});}}document.addEventListener('wpcf7submit',r);if(window.jQuery){jQuery(document).ajaxComplete(function(e,x,s){var d=s&&s.data;if(d&&typeof d.get==='function'&&d.get('action')==='elementor_pro_forms_send_form'){r();}});}})();", 'before' );
	}

	public static function front_html() {
		self::front_assets();
		return '<div class="fwmss-captcha" style="margin:8px 0 14px;min-height:78px"><div class="g-recaptcha" data-sitekey="' . esc_attr( trim( (string) FWMSS::opt( 'cap_site' ) ) ) . '"></div></div>';
	}

	public static function render_front() {
		echo self::front_html(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built with esc_attr above.
	}

	public static function cf7_field( $html ) {
		$box = self::front_html();
		$n   = preg_replace( '/(<(?:input|button)[^>]*wpcf7-submit)/', $box . '$1', $html, 1, $count );
		return $count ? $n : $html . $box;
	}

	public static function cf7_check( $spam ) {
		if ( $spam ) { return $spam; }
		return ! self::verify();
	}

	public static function wpforms_check( $fields, $entry, $form_data ) {
		if ( ! self::verify() && function_exists( 'wpforms' ) ) {
			wpforms()->process->errors[ $form_data['id'] ]['header'] = 'Please confirm you are not a robot.';
		}
	}

	public static function elementor_field( $content, $widget ) {
		if ( ! is_object( $widget ) || ! method_exists( $widget, 'get_name' ) || 'form' !== $widget->get_name() ) { return $content; }
		$box = self::front_html();
		$n   = preg_replace( '/(<div[^>]*elementor-field-type-submit)/', $box . '$1', $content, 1, $count );
		if ( ! $count ) { $n = preg_replace( '#(</form>)#i', $box . '$1', $content, 1, $count ); }
		return $count ? $n : $content;
	}

	public static function elementor_check( $record, $ajax_handler ) {
		if ( ! self::verify() ) {
			$ajax_handler->add_error( 'fwmss_captcha', 'Please confirm you are not a robot.' );
			$ajax_handler->add_error_message( 'Please confirm you are not a robot.' );
		}
	}

	public static function comment_check( $data ) {
		if ( is_user_logged_in() || ( isset( $data['comment_type'] ) && in_array( $data['comment_type'], array( 'pingback', 'trackback' ), true ) ) ) { return $data; }
		if ( ! self::verify() ) {
			wp_die( esc_html__( 'Please confirm you are not a robot.', 'fwm-security-shield' ), 403, array( 'back_link' => true ) );
		}
		return $data;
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
