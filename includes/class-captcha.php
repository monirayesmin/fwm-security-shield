<?php
/**
 * Google reCAPTCHA v2 ("I'm not a robot") on login, lost password, register, contact and comment forms.
 *
 * Contact forms: Contact Form 7, WPForms, Fluent Forms and Forminator. With "On contact forms" on, every
 * form of these plugins gets the box. With it off, only forms that contain [fwm_recaptcha] get it.
 * Whether a form must be checked is always decided from the form as saved in the database, never from
 * the request, so leaving the field out does not help a bot.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class FWMSS_Captcha {

	public static function active() {
		return FWMSS::opt( 'cap_enable' ) && '' !== trim( (string) FWMSS::opt( 'cap_site' ) ) && '' !== trim( (string) FWMSS::opt( 'cap_secret' ) );
	}

	const TAG = 'fwm_recaptcha';

	public static function init() {
		// The shortcode always exists, so it never shows up as plain text when reCAPTCHA is off.
		add_shortcode( self::TAG, array( __CLASS__, 'shortcode' ) );
		add_action( 'wpcf7_init', array( __CLASS__, 'cf7_tag' ) );
		add_action( 'wpforms_frontend_output_before', array( __CLASS__, 'wpforms_start' ) );
		add_action( 'wpforms_frontend_output_after', array( __CLASS__, 'form_end' ) );
		add_filter( 'fluentform/rendering_field_html_custom_html', array( __CLASS__, 'fluent_html' ), 10, 3 );
		add_filter( 'forminator_render_form_markup', array( __CLASS__, 'forminator_markup' ), 20, 4 );
		if ( ! self::active() ) { return; }
		// Contact Form 7.
		add_filter( 'wpcf7_form_elements', array( __CLASS__, 'cf7_field' ) );
		add_filter( 'wpcf7_spam', array( __CLASS__, 'cf7_check' ), 9, 2 );
		// WPForms.
		add_action( 'wpforms_display_submit_before', array( __CLASS__, 'wpforms_field' ) );
		add_action( 'wpforms_process', array( __CLASS__, 'wpforms_check' ), 10, 3 );
		// Fluent Forms.
		add_action( 'fluentform/render_item_submit_button', array( __CLASS__, 'fluent_field' ), 5, 2 );
		add_action( 'fluentform/render_item_custom_submit_button', array( __CLASS__, 'fluent_field' ), 5, 2 );
		add_filter( 'fluentform/validation_errors', array( __CLASS__, 'fluent_check' ), 10, 3 );
		// Forminator.
		add_filter( 'forminator_custom_form_submit_errors', array( __CLASS__, 'forminator_check' ), 10, 2 );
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
		if ( FWMSS::opt( 'cap_forms' ) && FWMSS::opt( 'cap_elementor' ) ) {
			// Elementor Pro Forms: only on sites that already used it before version 1.6.0 (see FWMSS::upgrade).
			// Elementor Pro has its own reCAPTCHA for new sites.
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

	/** Is a form of a supported plugin being printed right now? And did its box get a place already? */
	private static $in_form = false;
	private static $placed  = false;

	/** Loads the Google script once, only on pages that show a box, plus the code that draws and resets the boxes. */
	private static function front_assets() {
		if ( self::$front ) { return; }
		self::$front = true;
		wp_enqueue_script( 'fwmss-recaptcha-forms', 'https://www.google.com/recaptcha/api.js?onload=fwmssCaptcha&render=explicit', array(), null, true ); // phpcs:ignore WordPress.WP.EnqueuedResourceParameters
		wp_add_inline_script( 'fwmss-recaptcha-forms', <<<'JS'
(function(w,d){
	if(w.fwmssCaptcha){return;}
	var boxes=[],left=60;
	function draw(){
		if(!w.grecaptcha||!w.grecaptcha.render){return false;}
		d.querySelectorAll('.fwmss-captcha-box:not([data-ready])').forEach(function(el){
			el.setAttribute('data-ready','1');
			try{boxes.push({el:el,id:w.grecaptcha.render(el,{sitekey:el.getAttribute('data-sitekey')})});}catch(e){}
		});
		return true;
	}
	function reset(test){boxes.forEach(function(b){try{var t=w.grecaptcha.getResponse(b.id);if(t&&test(t,b.el)){w.grecaptcha.reset(b.id);}}catch(e){}});}
	w.fwmssCaptcha=draw;
	(function wait(){if(!draw()&&left-->0){setTimeout(wait,500);}})();
	function start(){
		draw();
		if(w.MutationObserver){var q=0;new MutationObserver(function(){if(!q){q=setTimeout(function(){q=0;draw();},200);}}).observe(d.body,{childList:true,subtree:true});}
		// An answer works only once, so draw a new box after every AJAX submit that used it.
		d.addEventListener('wpcf7submit',function(e){reset(function(t,el){return e.target.contains(el);});});
		if(w.jQuery){w.jQuery(d).ajaxComplete(function(e,x,s){
			var data=s&&s.data,text='';if(!data){return;}
			if(typeof data==='string'){text=data;}else if(typeof data.forEach==='function'){data.forEach(function(v){if(typeof v==='string'){text+=v+'\n';}});}else{try{text=JSON.stringify(data);}catch(err){}}
			reset(function(t){return text.indexOf(t)!==-1;});
		});}
	}
	if(d.readyState==='complete'){start();}else{w.addEventListener('load',start);}
})(window,document);
JS
		, 'before' );
	}

	public static function front_html() {
		self::front_assets();
		return '<div class="fwmss-captcha" style="margin:8px 0 14px;min-height:78px"><div class="fwmss-captcha-box" data-sitekey="' . esc_attr( trim( (string) FWMSS::opt( 'cap_site' ) ) ) . '"></div></div>';
	}

	public static function render_front() {
		echo self::front_html(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built with esc_attr above.
	}

	private static function message() {
		return __( 'Please confirm you are not a robot.', 'fwm-security-shield' );
	}

	/** A short note that only administrators see. */
	private static function admin_note( $text ) {
		if ( ! current_user_can( 'manage_options' ) ) { return ''; }
		return '<p class="fwmss-captcha-note" style="background:#fff8e5;border:1px solid #f0d79b;border-radius:6px;padding:8px 12px;font-size:13px;color:#1d2327">' . esc_html( $text ) . ' ' . esc_html__( '(Only administrators see this note.)', 'fwm-security-shield' ) . '</p>';
	}

	private static function off_note() {
		return self::admin_note( __( 'FWM Security: reCAPTCHA is off or its keys are missing, so no box is shown here.', 'fwm-security-shield' ) );
	}

	/** Box at the place of the shortcode in a supported form. A second shortcode in the same form prints nothing. */
	private static function place() {
		if ( self::$placed ) { return ''; }
		self::$placed = true;
		return self::active() ? self::front_html() : self::off_note();
	}

	/** Puts the box where the shortcode is in ready-made HTML. */
	private static function replace_tag( $html ) {
		return (string) preg_replace_callback( '/\[' . self::TAG . '[^\]]*\]/', function () { return self::place(); }, $html );
	}

	private static function has_tag( $text ) {
		return is_string( $text ) && (bool) preg_match( '/\[' . self::TAG . '[\s\/\]]/', $text );
	}

	public static function shortcode() {
		if ( self::$in_form ) { return self::place(); }
		if ( ! self::active() ) { return self::off_note(); }
		return self::front_html() . self::admin_note( __( 'FWM Security: this box is not inside a supported form, so nothing checks the answer. For a custom coded form, call fwm_recaptcha_verify() where the form is handled.', 'fwm-security-shield' ) );
	}

	public static function form_end() {
		self::$in_form = false;
	}

	/* Contact Form 7 */

	public static function cf7_tag() {
		if ( function_exists( 'wpcf7_add_form_tag' ) ) { wpcf7_add_form_tag( self::TAG, array( __CLASS__, 'cf7_tag_html' ), array( 'display-block' => true ) ); }
	}

	private static $cf7_done = false;

	public static function cf7_tag_html() {
		if ( self::$cf7_done ) { return ''; }
		self::$cf7_done = true;
		return self::active() ? self::front_html() : self::off_note();
	}

	public static function cf7_field( $html ) {
		$done = self::$cf7_done;
		self::$cf7_done = false; // Ready for the next form on the page.
		if ( $done || ! FWMSS::opt( 'cap_forms' ) ) { return $html; }
		$box = self::front_html();
		$n   = preg_replace( '/(<(?:input|button)[^>]*wpcf7-submit)/', $box . '$1', $html, 1, $count );
		return $count ? $n : $html . $box;
	}

	public static function cf7_check( $spam, $submission = null ) {
		if ( $spam ) { return $spam; }
		$form = is_object( $submission ) && method_exists( $submission, 'get_contact_form' ) ? $submission->get_contact_form() : ( class_exists( 'WPCF7_ContactForm' ) ? WPCF7_ContactForm::get_current() : null );
		if ( ! FWMSS::opt( 'cap_forms' ) && ! ( $form && self::has_tag( $form->prop( 'form' ) ) ) ) { return $spam; }
		if ( self::verify() ) { return $spam; }
		if ( is_object( $submission ) && method_exists( $submission, 'add_spam_log' ) ) { $submission->add_spam_log( array( 'agent' => 'fwm-security', 'reason' => 'reCAPTCHA' ) ); }
		return true;
	}

	/* WPForms */

	/** WPForms runs shortcodes in field descriptions and in HTML and Content fields. */
	private static function wpforms_has_tag( $form_data ) {
		foreach ( isset( $form_data['fields'] ) ? (array) $form_data['fields'] : array() as $f ) {
			foreach ( array( 'description', 'code', 'content' ) as $k ) {
				if ( isset( $f[ $k ] ) && self::has_tag( $f[ $k ] ) ) { return true; }
			}
		}
		return false;
	}

	public static function wpforms_start() {
		self::$in_form = true;
		self::$placed  = false;
	}

	public static function wpforms_field( $form_data = array() ) {
		if ( ! self::$placed && ( FWMSS::opt( 'cap_forms' ) || self::wpforms_has_tag( $form_data ) ) ) { echo self::place(); } // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in front_html().
	}

	public static function wpforms_check( $fields, $entry, $form_data ) {
		if ( ! FWMSS::opt( 'cap_forms' ) && ! self::wpforms_has_tag( $form_data ) ) { return; }
		if ( ! self::verify() && function_exists( 'wpforms' ) ) {
			wpforms()->process->errors[ $form_data['id'] ]['header'] = self::message();
		}
	}

	/* Fluent Forms */

	private static $fluent_done = array();

	/** Does this saved Fluent form need our check? Conversational forms draw their own screen without our box. */
	private static function fluent_needed( $form ) {
		$json = is_object( $form ) && isset( $form->form_fields ) ? (string) $form->form_fields : '';
		if ( '' === $json || ( class_exists( '\FluentForm\App\Helpers\Helper' ) && \FluentForm\App\Helpers\Helper::isConversionForm( $form->id ) ) ) { return false; }
		if ( self::has_tag( $json ) ) { return true; }
		return FWMSS::opt( 'cap_forms' ) && ! preg_match( '/"element"\s*:\s*"(recaptcha|hcaptcha|turnstile)"/', $json );
	}

	public static function fluent_html( $html, $data = array(), $form = null ) {
		if ( ! self::has_tag( $html ) ) { return $html; }
		$id = is_object( $form ) ? (int) $form->id : 0;
		self::$placed = ! empty( self::$fluent_done[ $id ] );
		$html = self::replace_tag( $html );
		self::$fluent_done[ $id ] = true;
		return $html;
	}

	public static function fluent_field( $item, $form = null ) {
		$id   = is_object( $form ) ? (int) $form->id : 0;
		$done = ! empty( self::$fluent_done[ $id ] );
		unset( self::$fluent_done[ $id ] ); // The same form can be on the page twice.
		if ( ! $done && self::fluent_needed( $form ) ) { self::render_front(); }
	}

	public static function fluent_check( $errors, $data, $form ) {
		if ( ! self::fluent_needed( $form ) ) { return $errors; }
		$token = is_array( $data ) && isset( $data['g-recaptcha-response'] ) && is_string( $data['g-recaptcha-response'] ) ? sanitize_text_field( $data['g-recaptcha-response'] ) : '';
		if ( ! self::verify( $token ) ) {
			$errors = is_array( $errors ) ? $errors : array();
			$errors['fwmss_captcha'] = array( self::message() );
		}
		return $errors;
	}

	/* Forminator */

	/** Does this Forminator form (its saved fields as an array) need our check? */
	private static function forminator_needed( $fields ) {
		$json = (string) wp_json_encode( $fields );
		if ( self::has_tag( $json ) ) { return true; }
		return FWMSS::opt( 'cap_forms' ) && ! preg_match( '/"type"\s*:\s*"captcha"/', $json );
	}

	public static function forminator_markup( $html, $fields = array(), $type = '', $settings = array() ) {
		if ( 'custom-form' !== $type ) { return $html; }
		self::$placed = false;
		$html = self::replace_tag( $html );
		if ( self::$placed || ! self::active() || ! self::forminator_needed( $fields ) ) { return $html; }
		$box = self::front_html();
		$n   = preg_replace( '/(<div[^>]*class="[^"]*forminator-row-last)/', $box . '$1', $html, 1, $count );
		if ( ! $count ) { $n = preg_replace( '/(<button[^>]*forminator-button-submit)/', $box . '$1', $html, 1, $count ); }
		if ( ! $count ) { $n = preg_replace( '#(</form>)#i', $box . '$1', $html, 1, $count ); }
		return $count ? $n : $html . $box;
	}

	public static function forminator_check( $errors, $form_id ) {
		$form   = class_exists( 'Forminator_API' ) ? Forminator_API::get_form( (int) $form_id ) : null;
		$fields = is_object( $form ) && ! is_wp_error( $form ) ? $form->get_fields_grouped() : array();
		if ( ! self::forminator_needed( $fields ) || self::verify() ) { return $errors; }
		$errors   = is_array( $errors ) ? $errors : array();
		$errors[] = array( 'submit' => self::message() );
		return $errors;
	}

	/* Elementor Pro (sites from before 1.6.0) */

	public static function elementor_field( $content, $widget ) {
		if ( ! is_object( $widget ) || ! method_exists( $widget, 'get_name' ) || 'form' !== $widget->get_name() ) { return $content; }
		$box = self::front_html();
		$n   = preg_replace( '/(<div[^>]*elementor-field-type-submit)/', $box . '$1', $content, 1, $count );
		if ( ! $count ) { $n = preg_replace( '#(</form>)#i', $box . '$1', $content, 1, $count ); }
		return $count ? $n : $content;
	}

	public static function elementor_check( $record, $ajax_handler ) {
		if ( ! self::verify() ) {
			$ajax_handler->add_error( 'fwmss_captcha', self::message() );
			$ajax_handler->add_error_message( self::message() );
		}
	}

	public static function comment_check( $data ) {
		if ( is_user_logged_in() || ( isset( $data['comment_type'] ) && in_array( $data['comment_type'], array( 'pingback', 'trackback' ), true ) ) ) { return $data; }
		if ( ! self::verify() ) {
			wp_die( esc_html( self::message() ), 403, array( 'back_link' => true ) );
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

	private static $seen = array();

	/**
	 * Checks a reCAPTCHA answer with Google. An answer can be used only once, so the result is kept
	 * for the rest of this request.
	 *
	 * @param string|null $token Answer, or null to read it from the submitted form.
	 * @return bool
	 */
	public static function verify( $token = null ) {
		if ( null === $token ) {
			$token = isset( $_POST['g-recaptcha-response'] ) && is_string( $_POST['g-recaptcha-response'] ) ? sanitize_text_field( wp_unslash( $_POST['g-recaptcha-response'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the WordPress login form has no nonce; reCAPTCHA is the check here.
		}
		if ( ! is_string( $token ) || '' === $token || strlen( $token ) > 8192 ) { return false; }
		if ( isset( self::$seen[ $token ] ) ) { return self::$seen[ $token ]; }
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
		self::$seen[ $token ] = ! empty( $j['success'] );
		return self::$seen[ $token ];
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

if ( ! function_exists( 'fwm_recaptcha_verify' ) ) {
	/**
	 * For custom coded forms: put [fwm_recaptcha] in the form (do_shortcode( '[fwm_recaptcha]' ) in PHP)
	 * and call this function where the form is handled, before anything is sent or saved:
	 *
	 *     if ( ! fwm_recaptcha_verify() ) { wp_die( 'Please confirm you are not a robot.' ); }
	 *
	 * @param string|null $token Optional answer. By default it is read from $_POST['g-recaptcha-response'].
	 * @return bool True when Google confirms the answer, or when reCAPTCHA is off or has no keys.
	 */
	function fwm_recaptcha_verify( $token = null ) {
		return ! FWMSS_Captcha::active() || FWMSS_Captcha::verify( $token );
	}
}
