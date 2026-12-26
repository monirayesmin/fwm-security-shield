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
(function(){var q=document.querySelector('.fwmss-cc-q');if(!q){return;}q.addEventListener('input',function(){var v=q.value.toLowerCase().trim();document.querySelectorAll('.fwmss-cc-list label').forEach(function(l){l.classList.toggle('is-hidden',v!==''&&l.getAttribute('data-n').indexOf(v)===-1);});});})();
/* Malware scan */
(function(){
	var box=document.getElementById('fwmss-scan'),d=window.FWMSS;if(!box||!d){return;}
	var ring=document.getElementById('fwmss-ring'),arc=document.getElementById('fwmss-arc'),pct=document.getElementById('fwmss-pct'),sub=document.getElementById('fwmss-sub'),now=document.getElementById('fwmss-now'),go=document.getElementById('fwmss-scan-go'),rep=document.getElementById('fwmss-report'),C=540.4;
	function esc(s){var e=document.createElement('div');e.textContent=s==null?'':String(s);return e.innerHTML;}
	function setP(p){arc.style.strokeDashoffset=C-C*Math.min(100,p)/100;pct.textContent=Math.round(p)+'%';}
	function steps(active,doneAll){var order=['core','plugins','uploads','db'],ai=order.indexOf(active);box.querySelectorAll('.fwmss-steps div').forEach(function(el,i){el.classList.toggle('is-done',doneAll||i<ai);el.classList.toggle('is-run',!doneAll&&i===ai);});}
	function stepOf(f){if(!f){return 'core';}if(/^wp-content\/uploads\//.test(f)){return 'uploads';}if(/^wp-content\//.test(f)){return 'plugins';}return 'core';}
	function post(a,x){var fd=new FormData();fd.append('action',a);fd.append('nonce',d.nonce);Object.keys(x||{}).forEach(function(k){fd.append(k,x[k]);});return fetch(d.ajax,{method:'POST',credentials:'same-origin',body:fd}).then(function(r){return r.text().then(function(t){try{return JSON.parse(t);}catch(e){throw new Error('The server stopped this step (HTTP '+r.status+'). It may have taken too long or run out of memory.');}});});}
	var tabOn='found';
	function show(r){
		ring.classList.remove('is-run');steps('',true);
		var bad=r.total>0;ring.classList.toggle('is-bad',bad);ring.classList.toggle('is-ok',!bad);setP(100);
		pct.textContent=bad?r.total:'\u2713';var nig=(r.ignored||[]).length;sub.textContent=bad?(r.total===1?'issue found':'issues found'):(nig?'Clean, '+nig+' ignored':'No known malware found');
		var dt=new Date(r.time*1000).toLocaleString();
		var h='<div class="fwmss-rep-h"><div><h3 class="'+(bad?'bad':'ok')+'">'+(bad?'\u26A0 '+r.total+' issue(s) found, '+r.critical+' critical':'\u2713 Your site is clean')+'</h3><p class="fwmss-note">Scanned '+esc(dt)+' · took '+Math.max(1,Math.round(r.took/60))+' min</p></div><a class="button" href="'+esc(d.dl)+'">Download report</a></div>';
		h+='<div class="fwmss-sum"><div><b>'+r.files+'</b>files scanned</div><div><b>'+(r.core_ok?r.core_n:'n/a')+'</b>core files checked</div><div><b>'+r.official+' + '+r.premium+'</b>wp.org + other plugins</div><div><b>'+r.tables+'</b>database tables</div></div>';
		if(!r.core_ok){h+='<p class="fwmss-note">Official core checksums could not be loaded, so core files were checked with patterns only.</p>';}
		var ig=r.ignored||[],fl=r.findings||[];
		if((r.skipped||[]).length){h+='<p class="fwmss-note">Skipped database tables: '+r.skipped.map(esc).join(', ')+'.</p>';}
		h+='<div class="fwmss-rtabs"><button type="button" data-t="found" class="'+(tabOn==='found'?'on':'')+'">Results Found ('+fl.length+')</button><button type="button" data-t="ign" class="'+(tabOn==='ign'?'on':'')+'">Ignored Results ('+ig.length+')</button></div><div class="fwmss-rlist" style="padding-top:10px">';
		var list=tabOn==='found'?fl:ig;
		if(!list.length){h+='<p class="fwmss-note">'+(tabOn==='found'?'No new issues have been found.':'Nothing is ignored.')+'</p>';}
		list.forEach(function(f){var g=f.ig;h+='<div class="fwmss-find"><span class="lv '+(g?'ignored':esc(f.s))+'">'+(g?'IGNORED':(f.s==='critical'?'CRITICAL':'SUSPICIOUS'))+'</span><div style="flex:1;min-width:0"><code>'+esc(f.w)+'</code><p>'+esc(f.m)+'</p>'+(f.x?'<pre>'+esc(f.x)+'</pre>':'')+(g?'<p class="ign-by">'+(g.mode==='always'?'Always ignored':'Ignored until it changes')+' · by '+esc(g.by)+' · '+esc(new Date(g.t*1000).toLocaleString())+'</p>':'')+'</div><div class="fwmss-ign">'+(g?'<button type="button" class="button" data-k="'+esc(f.k)+'" data-m="restore">Restore</button>':'<button type="button" class="button" data-k="'+esc(f.k)+'" data-m="change">Ignore until it changes</button><button type="button" class="button" data-k="'+esc(f.k)+'" data-m="always">Always ignore</button>')+'</div></div>';});
		h+='</div>';
		h+='<div class="fwmss-help"><p><strong>'+(bad?'Need help removing this malware?':'Want a full manual check?')+'</strong> This scanner only reports. Fix the items manually, then scan again. For a full manual scan and cleanup by experts, contact Fix WP Malware.</p><a class="button button-primary" target="_blank" rel="noopener" href="'+esc(d.help)+'">Get a full scan</a></div>';
		rep.innerHTML=h;go.textContent='Scan again';go.disabled=false;now.textContent='';
		rep.querySelectorAll('.fwmss-rtabs button').forEach(function(b){b.addEventListener('click',function(){tabOn=b.getAttribute('data-t');show(r);});});
		rep.querySelectorAll('.fwmss-ign button').forEach(function(b){b.addEventListener('click',function(){b.disabled=true;post('fwmss_scan_ignore',{k:b.getAttribute('data-k'),mode:b.getAttribute('data-m')}).then(function(j){if(!j||!j.success){throw new Error(j&&j.data&&j.data.message?j.data.message:'Could not save.');}d.report=j.data.report;show(j.data.report);}).catch(function(e){b.disabled=false;now.textContent='Error: '+e.message;});});});
	}
	function loop(){post('fwmss_scan_step').then(function(j){
		if(!j||!j.success){throw new Error(j&&j.data&&j.data.message?j.data.message:'Scan stopped.');}
		var r=j.data;if(r.done){show(r.report);return;}
		setP(r.pct);sub.textContent=r.phase==='db'?'Checking the database…':(r.pos+' / '+r.total+' files');now.textContent='Checking: '+r.now;steps(r.phase==='db'?'db':stepOf(r.now),false);loop();
	}).catch(function(e){ring.classList.remove('is-run');now.textContent='Error: '+e.message+' Click the button to try again.';go.disabled=false;});}
	go.addEventListener('click',function(){
		go.disabled=true;rep.innerHTML='';ring.classList.remove('is-bad','is-ok');ring.classList.add('is-run');setP(0);sub.textContent='Preparing…';now.textContent='Listing files and loading official checksums…';steps('core',false);
		post('fwmss_scan_start').then(function(j){if(!j||!j.success){throw new Error(j&&j.data&&j.data.message?j.data.message:'Could not start.');}loop();}).catch(function(e){ring.classList.remove('is-run');now.textContent='Error: '+e.message;go.disabled=false;});
	});
	if(d.report&&d.report.time){show(d.report);}
})();
