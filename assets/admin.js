/* FWM Security Shield admin: SSL fix and URL replace. */
( function () {
	'use strict';
	// Sub-menus inside a tab (Login, Updates).
	document.querySelectorAll( '.fwmss-subnav' ).forEach( function ( nav ) {
		var links = nav.querySelectorAll( 'a[data-pane]' );
		var root = nav.parentNode;
		var store = 'fwmss-pane-' + ( new URLSearchParams( location.search ).get( 'tab' ) || '' );
		function show( id ) {
			var found = false;
			links.forEach( function ( a ) {
				var on = a.getAttribute( 'data-pane' ) === id;
				a.classList.toggle( 'is-active', on );
				found = found || on;
			} );
			if ( ! found ) {
				id = links[ 0 ].getAttribute( 'data-pane' );
				links[ 0 ].classList.add( 'is-active' );
			}
			root.querySelectorAll( '.fwmss-pane' ).forEach( function ( p ) {
				p.hidden = p.getAttribute( 'data-pane' ) !== id;
			} );
			try { sessionStorage.setItem( store, id ); } catch ( e ) {}
		}
		links.forEach( function ( a ) {
			a.addEventListener( 'click', function ( e ) {
				e.preventDefault();
				show( a.getAttribute( 'data-pane' ) );
				history.replaceState( null, '', '#' + a.getAttribute( 'data-pane' ) );
			} );
		} );
		var start = location.hash.replace( '#', '' );
		if ( ! start ) {
			try { start = sessionStorage.getItem( store ) || ''; } catch ( e ) {}
		}
		show( start );
	} );

	var d = window.FWMSS;
	if ( ! d ) {
		return;
	}
	var t = d.i18n;

	function post( action, data ) {
		var fd = new FormData();
		fd.append( 'action', action );
		fd.append( 'nonce', d.nonce );
		Object.keys( data || {} ).forEach( function ( k ) {
			fd.append( k, data[ k ] );
		} );
		return fetch( d.ajax, { method: 'POST', credentials: 'same-origin', body: fd } ).then( function ( r ) {
			return r.json();
		} );
	}

	function logger( el ) {
		el.hidden = false;
		el.innerHTML = '';
		return function ( msg, cls ) {
			var p = document.createElement( 'p' );
			if ( cls ) {
				p.className = cls;
			}
			p.textContent = msg;
			el.appendChild( p );
			el.scrollTop = el.scrollHeight;
			return p;
		};
	}

	function errText( r ) {
		return ( r && r.data && r.data.message ) || 'Request failed';
	}

	async function runReplace( from, to, dry, skipGuid, log ) {
		var plan = await post( 'fwmss_sr_plan', { from: from, to: to } );
		if ( ! plan.success ) {
			throw new Error( errText( plan ) );
		}
		var totalRows = 0, totalChanges = 0, tables = plan.data.tables;
		var status = log( '…' );
		for ( var i = 0; i < tables.length; i++ ) {
			var last = '', done = false, rows = 0, changes = 0, guard = 0;
			status.textContent = '[' + ( i + 1 ) + '/' + tables.length + '] ' + tables[ i ];
			while ( ! done && guard < 100000 ) {
				guard++;
				var r = await post( 'fwmss_sr_step', { table: tables[ i ], last: last, from: from, to: to, dry: dry ? 1 : '', skip_guid: skipGuid ? 1 : '' } );
				if ( ! r.success ) {
					throw new Error( errText( r ) );
				}
				if ( r.data.last === last && ! r.data.done ) {
					break;
				}
				last = r.data.last;
				done = r.data.done;
				rows += r.data.rows;
				changes += r.data.changes;
			}
			if ( rows ) {
				log( tables[ i ] + ': ' + changes + ' ' + t.links + ', ' + rows + ' ' + t.rows );
			}
			totalRows += rows;
			totalChanges += changes;
		}
		status.remove();
		if ( ! dry ) {
			await post( 'fwmss_sr_done', {} );
		}
		return { rows: totalRows, changes: totalChanges };
	}

	function setBusy( btn, busy ) {
		btn.disabled = busy;
		btn.classList.toggle( 'is-busy', busy );
	}

	// Check SSL.
	var checkBtn = document.getElementById( 'fwmss-ssl-check' );
	var checkOut = document.getElementById( 'fwmss-ssl-result' );
	if ( checkBtn ) {
		checkBtn.addEventListener( 'click', function () {
			setBusy( checkBtn, true );
			checkOut.className = 'fwmss-note';
			checkOut.textContent = t.checking;
			post( 'fwmss_ssl_check', {} ).then( function ( r ) {
				setBusy( checkBtn, false );
				var ok = r.success && r.data.ok;
				checkOut.className = ok ? 'fwmss-ok' : 'fwmss-bad';
				checkOut.textContent = r.success ? r.data.message : errText( r );
			} );
		} );
	}

	// One-click SSL fix.
	var fixBtn = document.getElementById( 'fwmss-ssl-fix' );
	if ( fixBtn ) {
		fixBtn.addEventListener( 'click', async function () {
			var doDb = document.getElementById( 'fwmss-fix-db' ).checked;
			if ( doDb && ! window.confirm( t.confirm ) ) {
				return;
			}
			var log = logger( document.getElementById( 'fwmss-ssl-log' ) );
			setBusy( fixBtn, true );
			try {
				log( t.checking );
				var c = await post( 'fwmss_ssl_check', {} );
				if ( ! c.success ) {
					throw new Error( errText( c ) );
				}
				log( c.data.message, c.data.ok ? 'fwmss-ok' : 'fwmss-bad' );
				if ( ! c.data.ok && ! window.confirm( t.continue ) ) {
					setBusy( fixBtn, false );
					return;
				}
				if ( doDb ) {
					log( t.replacing );
					var res = await runReplace( fixBtn.dataset.from, fixBtn.dataset.to, false, true, log );
					log( t.replaced + ' ' + res.changes + ' ' + t.links + ', ' + res.rows + ' ' + t.rows, 'fwmss-ok' );
				}
				log( t.final );
				var f = await post( 'fwmss_ssl_finalize', {} );
				if ( ! f.success ) {
					throw new Error( errText( f ) );
				}
				( f.data.messages || [] ).forEach( function ( m ) {
					log( m, 'fwmss-bad' );
				} );
				if ( ! f.data.https ) {
					log( t.partial, 'fwmss-bad' );
					setBusy( fixBtn, false );
					return;
				}
				var done = log( t.finished + ' ', 'fwmss-ok' );
				var a = document.createElement( 'a' );
				a.href = f.data.login;
				a.textContent = f.data.login;
				done.appendChild( a );
			} catch ( e ) {
				log( t.error + ' ' + e.message, 'fwmss-bad' );
				setBusy( fixBtn, false );
			}
		} );
	}

	// Manual URL replace.
	var srBtn = document.getElementById( 'fwmss-sr-run' );
	if ( srBtn ) {
		srBtn.addEventListener( 'click', async function () {
			var from = document.getElementById( 'fwmss-sr-from' ).value.trim();
			var to = document.getElementById( 'fwmss-sr-to' ).value.trim();
			var dry = document.getElementById( 'fwmss-sr-dry' ).checked;
			var guid = document.getElementById( 'fwmss-sr-guid' ).checked;
			if ( ! dry && ! window.confirm( t.confirm ) ) {
				return;
			}
			var log = logger( document.getElementById( 'fwmss-sr-log' ) );
			setBusy( srBtn, true );
			try {
				log( from + '  →  ' + to );
				var res = await runReplace( from, to, dry, guid, log );
				log( ( dry ? t.dry + ' ' + t.found + ' ' : t.replaced + ' ' ) + res.changes + ' ' + t.links + ', ' + res.rows + ' ' + t.rows, 'fwmss-ok' );
			} catch ( e ) {
				log( t.error + ' ' + e.message, 'fwmss-bad' );
			}
			setBusy( srBtn, false );
		} );
	}
}() );
