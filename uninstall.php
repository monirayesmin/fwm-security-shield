<?php
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) { exit; }
delete_option( 'fwmss_settings' );
delete_option( 'fwmss_lock_log' );
delete_option( 'fwmss_active_locks' );
delete_option( 'fwmss_htaccess_headers' );
delete_option( 'fwmss_updates' );
foreach ( array( '_fwmss_2fa_secret', '_fwmss_2fa_pending', '_fwmss_2fa_backup', '_fwmss_2fa_last', '_fwmss_2fa_fails' ) as $fwmss_key ) {
	delete_metadata( 'user', 0, $fwmss_key, '', true );
}
