<?php
/**
 * Smart login limiter with growing lockouts.
 *
 * Tier 1: after N wrong logins, block for X minutes.
 * Tier 2: after N more wrong logins, block for Y minutes.
 * Tier 3: after N more wrong logins, block for Z minutes (repeats).
 * The tier goes back to 1 after "reset hours" without any wrong login.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class FWMSS_Limiter {
	const LOG   = 'fwmss_lock_log';
	const LOCKS = 'fwmss_active_locks';

	/**
	 * Our message for this request. Shown last, so other security plugins
	 * that rewrite login errors (e.g. "Invalid login details.") cannot hide it.
	 *
	 * @var string
	 */
	private static $notice = '';

	public static function init() {
		add_filter( 'authenticate', array( __CLASS__, 'authenticate' ), 99, 3 );
		add_filter( 'login_errors', array( __CLASS__, 'generic_errors' ) );
		add_filter( 'login_errors', array( __CLASS__, 'final_notice' ), PHP_INT_MAX );
		add_filter( 'wp_login_errors', array( __CLASS__, 'locked_on_load' ), 20 );
	}

	/**
	 * Remember and return our error.
	 *
	 * @param string $code Error code.
	 * @param string $html Message.
	 * @return WP_Error
	 */
	private static function fail( $code, $html ) {
		self::$notice = $html;
		return new WP_Error( $code, $html );
	}

	/**
	 * Show our message even if another plugin replaced the login errors.
	 *
	 * @param string $errors Error HTML.
	 * @return string
	 */
	public static function final_notice( $errors ) {
		return '' !== self::$notice ? self::$notice : $errors;
	}

	/**
	 * Show the remaining block time when a blocked visitor opens the login page.
	 *
	 * @param WP_Error $errors Login errors.
	 * @return WP_Error
	 */
	public static function locked_on_load( $errors ) {
		if ( ! FWMSS::opt( 'lim_enable' ) || ! ( $errors instanceof WP_Error ) || $errors->has_errors() ) {
			return $errors;
		}
		$ip = self::ip();
		if ( self::whitelisted( $ip ) ) {
			return $errors;
		}
		$s = self::state( $ip );
		if ( $s['until'] > time() ) {
			$msg = self::locked_text( $s['until'] - time() );
			self::$notice = $msg;
			$errors->add( 'fwmss_locked', $msg );
		}
		return $errors;
	}

	/**
	 * Message for a visitor who is blocked right now.
	 *
	 * @param int $seconds Seconds left.
	 * @return string
	 */
	private static function locked_text( $seconds ) {
		/* translators: %s: waiting time, e.g. "4 minutes". */
		return '<strong>' . esc_html__( 'Login blocked.', 'fwm-security-shield' ) . '</strong> ' . esc_html__( 'Too many wrong passwords from your connection.', 'fwm-security-shield' ) . ' ' . sprintf( esc_html__( 'Please try again in %s.', 'fwm-security-shield' ), '<strong>' . esc_html( self::wait_text( $seconds ) ) . '</strong>' );
	}

	public static function ip() {
		$src = FWMSS::opt( 'lim_ip_source' );
		$ip  = FWMSS::remote_addr();
		// Proxy headers are only trusted when the request really came through that proxy,
		// otherwise anyone could fake them to dodge lockouts or to block someone else.
		if ( 'cf' === $src && ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && FWMSS::via_cloudflare() ) {
			$ip = sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) );
		} elseif ( 'xff' === $src && ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) && FWMSS::via_private_proxy() ) {
			// The right-most address was added by our own proxy; the ones before it can be faked.
			$parts = array_map( 'trim', explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) ) );
			$ip    = (string) end( $parts );
		}
		$ip = trim( $ip );
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '0.0.0.0';
	}

	public static function whitelisted( $ip ) {
		$list = preg_split( '/[\s,]+/', (string) FWMSS::opt( 'lim_whitelist' ), -1, PREG_SPLIT_NO_EMPTY );
		return in_array( $ip, $list, true );
	}

	private static function key( $ip ) { return 'fwmss_l_' . md5( $ip ); }

	public static function state( $ip ) {
		$s = get_transient( self::key( $ip ) );
		return is_array( $s ) ? wp_parse_args( $s, array( 'fails' => 0, 'level' => 0, 'until' => 0 ) ) : array( 'fails' => 0, 'level' => 0, 'until' => 0 );
	}

	private static function store( $ip, $s ) {
		$hours = max( 1, (int) FWMSS::opt( 'lim_reset_hours' ) );
		set_transient( self::key( $ip ), $s, $hours * HOUR_IN_SECONDS );
	}

	private static function tier( $level ) {
		$n = min( 3, max( 1, $level + 1 ) );
		return array(
			max( 1, (int) FWMSS::opt( 'lim_t' . $n . '_attempts' ) ),
			max( 1, (int) FWMSS::opt( 'lim_t' . $n . '_minutes' ) ),
		);
	}

	private static function wait_text( $seconds ) {
		$m = (int) ceil( $seconds / 60 );
		if ( $m >= 60 && 0 === $m % 60 ) {
			/* translators: %d: number of hours. */
			return sprintf( _n( '%d hour', '%d hours', $m / 60, 'fwm-security-shield' ), $m / 60 );
		}
		/* translators: %d: number of minutes. */
		return sprintf( _n( '%d minute', '%d minutes', $m, 'fwm-security-shield' ), $m );
	}

	/**
	 * Is this visitor blocked right now? Returns seconds left, or 0.
	 *
	 * @return int
	 */
	public static function locked_for() {
		if ( ! FWMSS::opt( 'lim_enable' ) ) {
			return 0;
		}
		$ip = self::ip();
		if ( self::whitelisted( $ip ) ) {
			return 0;
		}
		$s = self::state( $ip );
		return $s['until'] > time() ? (int) ( $s['until'] - time() ) : 0;
	}

	/**
	 * Count a failed attempt that is not a password (e.g. a wrong two-factor code).
	 * Uses the same tiers as wrong passwords. Returns true when the visitor is now blocked.
	 *
	 * @param string $username User login.
	 * @return bool
	 */
	public static function count_failure( $username ) {
		if ( ! FWMSS::opt( 'lim_enable' ) ) {
			return false;
		}
		$ip = self::ip();
		if ( self::whitelisted( $ip ) ) {
			return false;
		}
		$s = self::state( $ip );
		list( $allowed, $minutes ) = self::tier( $s['level'] );
		++$s['fails'];
		if ( $s['fails'] >= $allowed ) {
			++$s['level'];
			$s['fails'] = 0;
			$s['until'] = time() + $minutes * MINUTE_IN_SECONDS;
			self::store( $ip, $s );
			self::record( $ip, (string) $username, $minutes, $s['until'] );
			return true;
		}
		self::store( $ip, $s );
		return false;
	}

	public static function authenticate( $user, $username, $password ) {
		if ( ! FWMSS::opt( 'lim_enable' ) ) { return $user; }
		if ( '' === (string) $username && '' === (string) $password ) { return $user; }
		$ip = self::ip();
		if ( self::whitelisted( $ip ) ) { return $user; }

		$s = self::state( $ip );
		if ( $s['until'] > time() ) {
			return self::fail( 'fwmss_locked', self::locked_text( $s['until'] - time() ) );
		}

		if ( $user instanceof WP_User ) {
			delete_transient( self::key( $ip ) );
			return $user;
		}

		if ( is_wp_error( $user ) ) {
			$codes = $user->get_error_codes();
			if ( ! array_diff( $codes, array( 'empty_username', 'empty_password' ) ) ) { return $user; }

			list( $allowed, $minutes ) = self::tier( $s['level'] );
			$s['fails']++;

			if ( $s['fails'] >= $allowed ) {
				$s['level']++;
				$s['fails'] = 0;
				$s['until'] = time() + $minutes * MINUTE_IN_SECONDS;
				self::store( $ip, $s );
				self::record( $ip, (string) $username, $minutes, $s['until'] );
				/* translators: 1: number of wrong attempts, 2: block time, e.g. "5 minutes". */
				return self::fail( 'fwmss_locked', '<strong>' . esc_html__( 'Login blocked.', 'fwm-security-shield' ) . '</strong> ' . sprintf( esc_html__( 'You entered a wrong password %1$d times, so login is blocked for %2$s.', 'fwm-security-shield' ), (int) $allowed, '<strong>' . esc_html( self::wait_text( $minutes * 60 ) ) . '</strong>' ) );
			}

			self::store( $ip, $s );
			$left = $allowed - $s['fails'];
			$msg  = in_array( 'fwmss_captcha', $codes, true ) ? $user->get_error_message() : self::base_message( $user );
			/* translators: 1: wrong attempts so far, 2: attempts allowed. */
			$count = sprintf( esc_html__( 'Wrong attempt %1$d of %2$d.', 'fwm-security-shield' ), (int) $s['fails'], (int) $allowed );
			/* translators: 1: attempts left, 2: block time, e.g. "5 minutes". */
			$next = sprintf( esc_html( _n( '%1$d attempt left before login is blocked for %2$s.', '%1$d attempts left before login is blocked for %2$s.', $left, 'fwm-security-shield' ) ), $left, esc_html( self::wait_text( $minutes * 60 ) ) );
			return self::fail( 'fwmss_failed', $msg . '<br><strong>' . $count . '</strong> ' . $next );
		}
		return $user;
	}

	private static function base_message( WP_Error $e ) {
		if ( FWMSS::opt( 'lim_generic' ) ) {
			return '<strong>' . esc_html__( 'Error:', 'fwm-security-shield' ) . '</strong> ' . esc_html__( 'The username or password is incorrect.', 'fwm-security-shield' );
		}
		return $e->get_error_message();
	}

	/** Hide "unknown username" vs "wrong password" when the limiter is off. */
	public static function generic_errors( $errors ) {
		if ( ! FWMSS::opt( 'lim_generic' ) || FWMSS::opt( 'lim_enable' ) ) { return $errors; }
		if ( preg_match( '/incorrect|not registered|unknown/i', wp_strip_all_tags( (string) $errors ) ) ) {
			return '<strong>' . esc_html__( 'Error:', 'fwm-security-shield' ) . '</strong> ' . esc_html__( 'The username or password is incorrect.', 'fwm-security-shield' );
		}
		return $errors;
	}

	private static function record( $ip, $username, $minutes, $until ) {
		$log = get_option( self::LOG, array() );
		if ( ! is_array( $log ) ) { $log = array(); }
		array_unshift( $log, array( 't' => time(), 'ip' => $ip, 'u' => substr( sanitize_user( $username ), 0, 60 ), 'm' => (int) $minutes ) );
		update_option( self::LOG, array_slice( $log, 0, 200 ), false );

		$locks        = self::locks();
		$locks[ $ip ] = (int) $until;
		update_option( self::LOCKS, $locks, false );

		if ( FWMSS::opt( 'lim_notify' ) && $minutes >= 60 ) {
			$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
			wp_mail(
				get_option( 'admin_email' ),
				sprintf( '[%s] Login blocked for %s', $site, self::wait_text( $minutes * 60 ) ),
				sprintf( "FWM Security Shield blocked an IP address after repeated failed logins.\n\nIP: %s\nUsername tried: %s\nBlocked until: %s\nSite: %s\n", $ip, $username, wp_date( 'Y-m-d H:i', $until ), home_url() )
			);
		}
	}

	/** Active locks (expired ones are dropped). */
	public static function locks() {
		$locks = get_option( self::LOCKS, array() );
		if ( ! is_array( $locks ) ) { $locks = array(); }
		$now   = time();
		$clean = array_filter( $locks, function ( $u ) use ( $now ) { return (int) $u > $now; } );
		if ( count( $clean ) !== count( $locks ) ) { update_option( self::LOCKS, $clean, false ); }
		return $clean;
	}

	public static function unlock( $ip ) {
		delete_transient( self::key( $ip ) );
		$locks = self::locks();
		unset( $locks[ $ip ] );
		update_option( self::LOCKS, $locks, false );
	}
}
