<?php
/**
 * Client build only: also hide updates of blocked premium plugins that use their own
 * updater (for example Elementor Pro). Not included in the WordPress.org version.
 *
 * @package FWM_Security_Shield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'FWMSS_UPDATES_ALL', true );
add_filter( 'site_transient_update_plugins', array( 'FWMSS_Updates', 'strip_plugins' ), PHP_INT_MAX );
