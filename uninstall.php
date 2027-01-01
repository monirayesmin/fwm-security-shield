<?php
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) { exit; }
// Keep the settings when the other copy of this plugin is still installed: both use the same ones.
foreach ( (array) glob( WP_PLUGIN_DIR . '/fwm-security*/includes/class-scanner.php' ) as $fwmss_copy ) {
	if ( wp_normalize_path( dirname( $fwmss_copy, 2 ) ) !== wp_normalize_path( __DIR__ ) ) { return; }
}
delete_option( 'fwmss_settings' );
delete_option( 'fwmss_version' );
delete_option( 'fwmss_lock_log' );
delete_option( 'fwmss_active_locks' );
delete_option( 'fwmss_htaccess_headers' );
// @client-only-start
delete_option( 'fwmss_updates' );
delete_transient( 'fwmss_remote_sigs' );
// @client-only-end
foreach ( array( '_fwmss_2fa_secret', '_fwmss_2fa_pending', '_fwmss_2fa_backup', '_fwmss_2fa_last', '_fwmss_2fa_fails' ) as $fwmss_key ) {
	delete_metadata( 'user', 0, $fwmss_key, '', true );
}
foreach ( array( 'fwmss_fw_log', 'fwmss_geo_updated', 'fwmss_scan_report', 'fwmss_scan_job', 'fwmss_scan_lock', 'fwmss_scan_last', 'fwmss_scan_ignored', 'fwmss_404_page' ) as $fwmss_opt ) {
	delete_option( $fwmss_opt );
}
wp_clear_scheduled_hook( 'fwmss_geo_update' );
wp_clear_scheduled_hook( 'fwmss_404_refresh' );
wp_clear_scheduled_hook( 'fwmss_scan_tick' );
$fwmss_up = wp_upload_dir( null, false );
foreach ( array( 'fwmss-geo', 'fwmss-scan' ) as $fwmss_dir ) {
	$fwmss_path = trailingslashit( $fwmss_up['basedir'] ) . $fwmss_dir;
	if ( is_dir( $fwmss_path ) ) {
		foreach ( (array) scandir( $fwmss_path ) as $fwmss_file ) {
			if ( is_file( $fwmss_path . '/' . $fwmss_file ) ) { wp_delete_file( $fwmss_path . '/' . $fwmss_file ); }
		}
		@rmdir( $fwmss_path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
	}
}
