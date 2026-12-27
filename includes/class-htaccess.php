<?php
/**
 * Writes and removes the plugin's .htaccess rules (Apache / LiteSpeed only).
 * Our block is always placed at the top of the file, so the HTTPS redirect
 * runs before the WordPress rewrite rules.
 *
 * @package FWM_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * .htaccess helper.
 */
class FWMSS_Htaccess {
	const MARKER = 'FWM Security';

	/**
	 * Direct filesystem access, or null when WordPress cannot write files directly.
	 *
	 * @return WP_Filesystem_Base|null
	 */
	private static function fs() {
		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( 'direct' !== get_filesystem_method() ) {
			return null;
		}
		if ( empty( $wp_filesystem ) && ! WP_Filesystem() ) {
			return null;
		}
		return $wp_filesystem;
	}

	/**
	 * Path of the root .htaccess file.
	 *
	 * @return string
	 */
	public static function root_file() {
		if ( ! function_exists( 'get_home_path' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		return get_home_path() . '.htaccess';
	}

	/**
	 * Path of wp-content/uploads/.htaccess.
	 *
	 * @return string
	 */
	public static function uploads_file() {
		$u = wp_get_upload_dir();
		return trailingslashit( $u['basedir'] ) . '.htaccess';
	}

	/**
	 * Can we write this file?
	 *
	 * @param string $file Path.
	 * @return bool
	 */
	public static function writable( $file ) {
		$fs = self::fs();
		if ( ! $fs ) {
			return false;
		}
		return $fs->exists( $file ) ? $fs->is_writable( $file ) : $fs->is_writable( dirname( $file ) );
	}

	/**
	 * True when security headers are sent from .htaccess instead of PHP.
	 *
	 * @return bool
	 */
	public static function headers_via_htaccess() {
		if ( 'php' === FWMSS::opt( 'hdr_mode' ) || ! FWMSS::is_apache_like() ) {
			return false;
		}
		return (bool) get_option( 'fwmss_htaccess_headers', 0 );
	}

	/**
	 * Header directives for .htaccess.
	 *
	 * @return string[]
	 */
	public static function header_lines() {
		$o = FWMSS::all();
		$l = array();
		if ( $o['hdr_enable'] ) {
			foreach ( FWMSS_Headers::header_list() as $name => $value ) {
				if ( 'Strict-Transport-Security' === $name ) {
					if ( 0 === strpos( home_url(), 'https://' ) ) {
						$l[] = 'Header always set Strict-Transport-Security "' . $value . '"';
					}
					continue;
				}
				$l[] = 'Header always set ' . $name . ' "' . str_replace( '"', '\\"', $value ) . '"';
			}
		}
		if ( $o['hdr_poweredby'] ) {
			$l[] = 'Header always unset X-Powered-By';
			$l[] = 'Header unset X-Powered-By';
		}
		return $l;
	}

	/**
	 * All rules for the root .htaccess, and whether security headers are among them.
	 *
	 * @return array{0:string[],1:bool}
	 */
	public static function root_rules() {
		$o     = FWMSS::all();
		$rules = array();

		if ( 'htaccess' === FWMSS_SSL::redirect_mode() && 0 === strpos( home_url(), 'https://' ) ) {
			$rules[] = '<IfModule mod_rewrite.c>';
			$rules[] = 'RewriteEngine On';
			$rules[] = 'RewriteCond %{HTTPS} !=on';
			$rules[] = 'RewriteCond %{HTTP:X-Forwarded-Proto} !https [NC]';
			$rules[] = 'RewriteCond %{HTTP:X-Forwarded-SSL} !on [NC]';
			$rules[] = 'RewriteCond %{HTTP:CF-Visitor} !https [NC]';
			$rules[] = 'RewriteCond %{REQUEST_URI} !^/\.well-known/ [NC]';
			$rules[] = 'RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]';
			$rules[] = '</IfModule>';
		}

		$use_headers = ( 'php' !== $o['hdr_mode'] );
		$hl          = $use_headers ? self::header_lines() : ( $o['hdr_poweredby'] ? array( 'Header always unset X-Powered-By', 'Header unset X-Powered-By' ) : array() );
		if ( $hl ) {
			$rules[] = '<IfModule mod_headers.c>';
			$rules   = array_merge( $rules, $hl );
			$rules[] = '</IfModule>';
		}

		$files = array();
		if ( $o['h_block_files'] ) {
			$files = array( 'readme\.html', 'license\.txt', 'wp-config-sample\.php' );
		}
		if ( $o['h_xmlrpc'] ) {
			$files[] = 'xmlrpc\.php';
		}
		if ( $files ) {
			$rules = array_merge( $rules, self::deny_block( '^(' . implode( '|', $files ) . ')$' ) );
		}
		if ( $o['h_no_indexes'] ) {
			$rules[] = 'Options -Indexes';
		}
		return array( $rules, $use_headers && $o['hdr_enable'] && (bool) $hl );
	}

	/**
	 * Deny access to files matching a pattern.
	 *
	 * @param string $pattern FilesMatch regex.
	 * @return string[]
	 */
	private static function deny_block( $pattern ) {
		return array(
			'<FilesMatch "' . $pattern . '">',
			'<IfModule mod_authz_core.c>',
			'Require all denied',
			'</IfModule>',
			'<IfModule !mod_authz_core.c>',
			'Order allow,deny',
			'Deny from all',
			'</IfModule>',
			'</FilesMatch>',
		);
	}

	/**
	 * Remove our block from text.
	 *
	 * @param string $text File contents.
	 * @return string
	 */
	private static function strip_text( $text ) {
		$q = preg_quote( self::MARKER, '/' );
		// Versions up to 1.6.0 wrote "FWM Security Shield" in the marker lines.
		$n = preg_replace( '/# BEGIN ' . $q . '(?: Shield)?[ \t]*\R.*?# END ' . $q . '(?: Shield)?[ \t]*(?:\R|$)/s', '', $text );
		return null === $n ? $text : $n;
	}

	/**
	 * Put our block at the top of a file (or remove it when $lines is empty).
	 *
	 * @param string   $file  Path.
	 * @param string[] $lines Rules.
	 * @return bool
	 */
	private static function put_block( $file, array $lines ) {
		$fs = self::fs();
		if ( ! $fs ) {
			return false;
		}
		$old = $fs->exists( $file ) ? (string) $fs->get_contents( $file ) : '';
		$new = ltrim( self::strip_text( $old ) );
		if ( $lines ) {
			$block = '# BEGIN ' . self::MARKER . "\n# Managed by the FWM Security plugin. Change these in the plugin settings.\n" . implode( "\n", $lines ) . "\n# END " . self::MARKER . "\n";
			$new   = $block . ( '' !== $new ? "\n" . $new : '' );
		}
		if ( $new === $old ) {
			return true;
		}
		if ( '' === trim( $new ) && false !== strpos( $file, 'uploads' ) ) {
			return $fs->delete( $file );
		}
		return $fs->put_contents( $file, $new, FS_CHMOD_FILE );
	}

	/**
	 * Write (or refresh) all rules.
	 *
	 * @return string[] Status messages.
	 */
	public static function write() {
		$status = array();
		if ( ! FWMSS::is_apache_like() ) {
			update_option( 'fwmss_htaccess_headers', 0 );
			$status[] = __( 'This server is not Apache or LiteSpeed, so no .htaccess rules were written. Headers and the HTTPS redirect are handled by WordPress instead.', 'fwm-security-shield' );
			return $status;
		}
		$file = self::root_file();
		list( $rules, $headers_in_file ) = self::root_rules();
		if ( self::writable( $file ) && self::put_block( $file, $rules ) ) {
			update_option( 'fwmss_htaccess_headers', $headers_in_file ? 1 : 0 );
		} else {
			update_option( 'fwmss_htaccess_headers', 0 );
			$status[] = __( '.htaccess could not be written, so file blocking rules were skipped. Headers and the HTTPS redirect are handled by WordPress instead.', 'fwm-security-shield' );
		}

		$up = self::uploads_file();
		if ( FWMSS::opt( 'h_uploads_php' ) ) {
			if ( ! ( self::writable( $up ) && self::put_block( $up, self::deny_block( '\.(?i:php[0-9]?|phtml|phar|pht)$' ) ) ) ) {
				$status[] = __( 'uploads/.htaccess could not be written.', 'fwm-security-shield' );
			}
		} elseif ( self::fs() && self::fs()->exists( $up ) ) {
			self::put_block( $up, array() );
		}
		return $status;
	}

	/**
	 * True when the HTTPS redirect rule is active in .htaccess.
	 *
	 * @return bool
	 */
	public static function redirect_in_file() {
		$fs = self::fs();
		if ( ! $fs || ! FWMSS::is_apache_like() ) {
			return false;
		}
		$file = self::root_file();
		return $fs->exists( $file ) && false !== strpos( (string) $fs->get_contents( $file ), 'https://%{HTTP_HOST}%{REQUEST_URI} [R=301' );
	}

	/**
	 * Remove all our rules.
	 */
	public static function remove() {
		if ( self::fs() ) {
			self::put_block( self::root_file(), array() );
			if ( self::fs()->exists( self::uploads_file() ) ) {
				self::put_block( self::uploads_file(), array() );
			}
		}
		update_option( 'fwmss_htaccess_headers', 0 );
	}
}
