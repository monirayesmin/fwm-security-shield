/* FWM Security admin: SSL fix and URL replace. */
( function () {
	'use strict';
	// Sub-menus inside a tab.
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

	// Login URL: show only the fields of the chosen option.
	var block = document.getElementById( 'fwmss-block' );
	if ( block ) {
		block.addEventListener( 'change', function () {
			document.querySelectorAll( '[data-block]' ).forEach( function ( el ) {
				el.hidden = el.getAttribute( 'data-block' ) !== block.value;
			} );
		} );
	}

	// @client-only-start
	// Updates: a blocked item cannot update by itself.
	document.querySelectorAll( '.fwmss-upd' ).forEach( function ( table ) {
		var all = table.parentNode.querySelector( 'input[name^="upd_all_"]' );
		function sync() {
			table.querySelectorAll( 'tr' ).forEach( function ( row ) {
				var btn = row.querySelector( '.fwmss-auto' );
				var no = row.querySelector( 'input[value=block]' );
				if ( btn && no ) {
					var locked = no.checked || !! ( all && all.checked );
					btn.classList.toggle( 'is-locked', locked );
					btn.querySelector( 'input' ).disabled = locked;
				}
			} );
		}
		table.addEventListener( 'change', sync );
		if ( all ) { all.addEventListener( 'change', sync ); }
		sync();
	} );
	// @client-only-end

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
	var ring=document.getElementById('fwmss-ring'),arc=document.getElementById('fwmss-arc'),pct=document.getElementById('fwmss-pct'),sub=document.getElementById('fwmss-sub'),now=document.getElementById('fwmss-now'),go=document.getElementById('fwmss-scan-go'),rep=document.getElementById('fwmss-report'),halt=document.getElementById('fwmss-scan-stop'),bg=document.getElementById('fwmss-bgnote'),run=0,bad=0,C=540.4;
	function esc(s){var e=document.createElement('div');e.textContent=s==null?'':String(s);return e.innerHTML;}
	function setP(p){arc.style.strokeDashoffset=C-C*Math.min(100,p)/100;pct.textContent=Math.round(p)+'%';}
	function steps(active,doneAll){var order=['core','plugins','uploads','db'],ai=order.indexOf(active);box.querySelectorAll('.fwmss-steps div').forEach(function(el,i){el.classList.toggle('is-done',doneAll||i<ai);el.classList.toggle('is-run',!doneAll&&i===ai);});}
	function stepOf(f){if(!f){return 'core';}if(/^wp-content\/uploads\//.test(f)){return 'uploads';}if(/^wp-content\//.test(f)){return 'plugins';}return 'core';}
	function post(a,x){var fd=new FormData();fd.append('action',a);fd.append('nonce',d.nonce);Object.keys(x||{}).forEach(function(k){fd.append(k,x[k]);});return fetch(d.ajax,{method:'POST',credentials:'same-origin',body:fd}).then(function(r){return r.text().then(function(t){try{return JSON.parse(t);}catch(e){throw new Error('The server stopped this step (HTTP '+r.status+'). It may have taken too long or run out of memory.');}});});}
	var T=d.scan||{},tabOn='found',flt='all',open={},last=null,skipOn=false;
	function tx(k){var a=arguments;return String(T[k]||'').replace(/%(\d)\$s/g,function(m,n){return a[n]==null?'':a[n];});}
	function when(t){return new Date(t*1000).toLocaleString();}
	function save(k,mode){return post('fwmss_scan_ignore',{k:k,mode:mode}).then(function(j){if(!j||!j.success){throw new Error(j&&j.data&&j.data.message?j.data.message:tx('fail'));}d.report=j.data.report;});}
	function failed(e){now.textContent='Error: '+e.message;}
	function move(f,mode,from){
		save(f.k,mode).then(function(){
			last={k:f.k,mode:from==='found'?'restore':f.ig.mode,f:f,msg:tx(mode==='safe'?'toSafe':mode==='restore'?'toFound':'toIgn')};
			delete open[f.k];flt='all';now.textContent='';show(d.report);
			var u=rep.querySelector('.fwmss-undo button');if(u){u.focus();}
		}).catch(failed);
	}
	function view(f){
		var dl=document.createElement('dialog');dl.className='fwmss-dlg';
		var title=f.f?tx('viewFile'):f.p?tx('viewPost'):tx('viewText');
		dl.innerHTML='<h3>'+esc(title)+'</h3><code>'+esc(f.w)+'</code><div class="b"><p>'+esc(tx('loading'))+'</p></div><div class="r"><button type="button" class="button" data-c>'+esc(tx('close'))+'</button></div>';
		(document.querySelector('.fwmss')||document.body).appendChild(dl);
		dl.querySelector('[data-c]').addEventListener('click',function(){dl.close();});
		dl.addEventListener('close',function(){dl.remove();});
		if(dl.showModal){dl.showModal();}else{dl.setAttribute('open','');}
		post('fwmss_scan_view',{k:f.k}).then(function(j){
			var b=dl.querySelector('.b');
			if(!j||!j.success){b.innerHTML='<p>'+esc(j&&j.data&&j.data.message?j.data.message:'Error')+'</p>';return;}
			var L=j.data.lines,h='<pre>';
			L.forEach(function(l){h+='<span'+(l[2]?' class="hit"':'')+'><i>'+l[0]+'</i>'+esc(l[1])+'</span>';});
			h+='</pre><p class="fwmss-note">'+esc(tx('readonly'))+(L.length&&L.length<j.data.total?' '+esc(tx('lines',L[0][0],L[L.length-1][0],j.data.total)):'')+'</p>';
			b.innerHTML=h;
			if(/^https?:\/\//.test(j.data.edit||'')){var a=document.createElement('a');a.className='button';a.target='_blank';a.rel='noopener';a.href=j.data.edit;a.textContent=tx('edit');dl.querySelector('.r').prepend(a);}
			var hit=b.querySelector('.hit');if(hit){var p=b.querySelector('pre');p.scrollTop=Math.max(0,hit.offsetTop-p.offsetTop-120);}
		}).catch(function(e){dl.querySelector('.b').textContent='Error: '+e.message;});
	}
	function show(r){
		busy(false);
		ring.classList.remove('is-run');steps('',true);
		var lists={found:r.findings||[],safe:r.safe||[],ign:r.ignored||[]},n=lists.found.length,crit=r.critical,bad=n>0,warn=bad&&!crit;
		ring.classList.toggle('is-bad',bad&&!warn);ring.classList.toggle('is-warn',warn);ring.classList.toggle('is-ok',!bad);setP(100);
		pct.textContent=bad?n:'\u2713';sub.textContent=bad?(warn?tx('review'):tx(n===1?'issue1':'issues')):tx('clean');
		var head=bad?(warn?tx(n===1?'hWarn1':'hWarn',n):'\u26A0 '+tx(n===1?'hBad1':'hBad',n,crit)):'\u2713 '+tx('hClean');
		var h='<div class="fwmss-rep-h"><div><h3 class="'+(warn?'warn':bad?'bad':'ok')+'">'+esc(head)+'</h3><p class="fwmss-note">Scanned '+esc(when(r.time))+' · took '+Math.max(1,Math.round(r.took/60))+' min</p></div><a class="button" href="'+esc(d.dl)+'">Download report</a></div>';
		var sk=r.skip||{n:0,logs:[],other:[]};
		function num(x){return (+x||0).toLocaleString('en-US');}
		h+='<div class="fwmss-sum">'+[[num(r.files),'sFiles'],[r.core_ok?num(r.core_n):'n/a','sCore'],[num(+r.official+ +r.premium),'sPlugins'],[num(Math.max(0,r.tables-sk.n)),'sTables']].map(function(x){return '<div><b>'+x[0]+'</b>'+esc(tx(x[1]))+'</div>';}).join('')+'</div>';
		if(!r.core_ok){h+='<p class="fwmss-note">Official core checksums could not be loaded, so core files were checked with patterns only.</p>';}
		if(sk.n){h+='<details class="fwmss-skip"'+(skipOn?' open':'')+'><summary><i>\u2713</i><span><b>'+esc(tx(sk.n===1?'sk1':'sk',sk.n))+'</b> '+esc(tx('skWhy'))+'</span><em class="s">'+esc(tx('skShow'))+'</em><em class="d">'+esc(tx('skHide'))+'</em></summary><div>'+sk.logs.map(function(g){return '<p><b>'+esc(g[0])+' ('+g[1].length+')</b><span>'+g[1].map(function(t){return '<code>'+esc(t)+'</code>';}).join('')+'</span></p>';}).join('')+(+r.ai_n?'<p class="fwmss-note">'+esc(tx('skAi',r.ai_n))+'</p>':'')+'</div></details>';}
		else if(+r.ai_n){h+='<p class="fwmss-note">'+esc(tx('skAi',r.ai_n))+'</p>';}
		if(sk.other.length){h+='<div class="fwmss-nc"><p>'+esc(tx('skOther',sk.other.join(', ')))+'</p></div>';}
		h+='<div class="fwmss-rtabs">';
		[['found','found'],['safe','safe'],['ign','ignored']].forEach(function(t){h+='<button type="button" data-t="'+t[0]+'" class="'+(tabOn===t[0]?'on':'')+'">'+esc(tx(t[1]))+' ('+lists[t[0]].length+')</button>';});
		h+='</div><div class="fwmss-rlist" style="padding-top:10px">';
		if(last){h+='<div class="fwmss-undo" role="status"><span>'+esc(last.msg)+'</span><button type="button" class="button">'+esc(tx('undo'))+'</button></div>';}
		if(tabOn==='found'){
			var c=r.nocheck_n||{},big=+c.big||0,rd=+c.read||0,hard=+c.hard||0,nc=big+rd+hard,notes='';
			if(nc){notes+='<p><b>'+esc(tx(nc===1?'nc1':'nc',nc))+'</b> '+esc([big?tx('ncBig',big):'',rd?tx('ncRead',rd):'',hard?tx('ncHard',hard):''].filter(Boolean).join(' '))+'</p><details><summary>'+esc(tx('ncShow'))+'</summary><ul>'+(r.nocheck||[]).map(function(f){return '<li><code>'+esc(f.w)+'</code></li>';}).join('')+'</ul></details>';}
			if(r.own_ok===false){notes+='<p>'+esc(tx('ownNo'))+'</p>';}
			if((r.partly||[]).length){notes+='<p>'+esc(tx('partly',r.partly.join(', ')))+'</p>';}
			if(+r.more){notes+='<p>'+esc(tx('more',r.more))+'</p>';}
			if(notes){h+='<div class="fwmss-nc">'+notes+'</div>';}
			if(n){h+='<div class="fwmss-filter">'+[['all',n],['critical',crit],['suspicious',n-crit]].map(function(x){return '<button type="button" data-f="'+x[0]+'" aria-pressed="'+(flt===x[0])+'" class="'+(flt===x[0]?'on':'')+'">'+esc(tx(x[0]))+' ('+x[1]+')</button>';}).join('')+'</div>';}
		}
		if(!lists[tabOn].length){h+='<p class="fwmss-note">'+esc(tx({found:'none',safe:'noSafe',ign:'noIgn'}[tabOn]))+'</p>';}
		lists[tabOn].forEach(function(f,i){
			if(tabOn==='found'&&flt!=='all'&&f.s!==flt){return;}
			var g=f.ig,o=!!open[f.k],lv=g?(g.mode==='safe'?['safe',tx('bSafe')]:['ignored',tx('bIgnored')]):[f.s==='critical'?'critical':'suspicious',tx(f.s==='critical'?'critical':'suspicious').toUpperCase()];
			function b(l,mode,cls){return '<button type="button" class="button'+(cls||'')+'" data-i="'+i+'" data-m="'+mode+'">'+esc(l)+'</button>';}
			function row(k,v){return v?'<p><b>'+esc(tx(k))+':</b> '+esc(v)+'</p>':'';}
			h+='<div class="fwmss-find'+(o?' is-open':'')+'"><button type="button" class="fwmss-sumrow" aria-expanded="'+o+'" data-o="'+i+'"><span class="lv '+lv[0]+'">'+esc(lv[1])+'</span><span class="tx"><strong>'+esc(f.t||f.m)+'</strong><code>'+esc(f.w)+'</code></span><span class="dt">'+esc(tx('foundOn',when(r.time)))+'</span><i class="ch"></i></button>';
			if(o){
				h+='<div class="fwmss-det">'+row(f.f?'filename':'location',f.f||f.w)+row('type',f.ty)+row('what',f.m)+row('details',f.de)+(f.x?'<p><b>'+esc(tx(f.a?'email':'matched'))+':</b></p><pre>'+esc(f.x)+'</pre>':'');
				if(g){h+='<p class="ign-by">'+esc(f.a&&g.mode==='safe'?tx('byAdmin'):tx({safe:'bySafe',always:'byAlways',change:'byChange'}[g.mode]))+' · '+esc(tx('by',g.by))+' · '+esc(when(g.t))+'</p>';}
				h+='<div class="fwmss-acts">';
				if(g){h+=b(tx('back'),'restore');}
				else if(f.a){h+=b(tx('iKnow'),'safe',' button-primary');}
				else{h+='<button type="button" class="button" data-v="'+i+'">'+esc(tx(f.f?'viewFile':f.p?'viewPost':'viewText'))+'</button><a class="button'+(f.s==='critical'?' button-primary':'')+'" target="_blank" rel="noopener" href="'+esc(d.help)+'">'+esc(tx('fix'))+'</a><span class="sp"></span>'+b(tx('itsSafe'),'safe',' is-safe')+b(tx('always'),'always');}
				h+='</div></div>';
			}
			h+='</div>';
		});
		h+='</div>';
		h+='<div class="fwmss-help"><p><strong>'+esc(tx(bad?'helpBad':'helpOk'))+'</strong> '+esc(tx(bad?'helpBad2':'helpOk2'))+'</p><a class="button button-primary" target="_blank" rel="noopener" href="'+esc(d.help)+'">'+esc(tx('helpBtn'))+'</a></div>';
		rep.innerHTML=h;go.textContent='Scan again';go.disabled=false;
		var sb=rep.querySelector('.fwmss-skip');if(sb){sb.addEventListener('toggle',function(){skipOn=sb.open;});}
		function on(sel,fn){rep.querySelectorAll(sel).forEach(function(b){b.addEventListener('click',function(){fn(b);});});}
		on('[data-t]',function(b){tabOn=b.getAttribute('data-t');last=null;show(r);});
		on('[data-f]',function(b){flt=b.getAttribute('data-f');show(r);});
		on('[data-o]',function(b){var k=lists[tabOn][b.getAttribute('data-o')].k;if(open[k]){delete open[k];}else{open[k]=1;}show(r);var x=rep.querySelector('[data-o="'+b.getAttribute('data-o')+'"]');if(x){x.focus();}});
		on('[data-m]',function(b){b.disabled=true;move(lists[tabOn][b.getAttribute('data-i')],b.getAttribute('data-m'),tabOn);});
		on('[data-v]',function(b){view(lists[tabOn][b.getAttribute('data-v')]);});
		on('.fwmss-undo button',function(b){b.disabled=true;save(last.k,last.mode).then(function(){last=null;show(d.report);}).catch(failed);});
	}
	function busy(on){go.hidden=on;go.disabled=on;halt.hidden=!on;halt.disabled=false;bg.hidden=!on;}
	function idle(msg){
		run++;busy(false);ring.classList.remove('is-run');
		if(d.report&&d.report.time){show(d.report);}else{setP(0);sub.textContent=tx('ready');steps('',false);go.textContent=tx('start');}
		now.textContent=msg||'';
	}
	function paint(r){
		var p=r.phase==='prep';setP(r.pct);
		sub.textContent=p?tx('prep'):r.phase==='db'?tx('dbNow'):tx('files',r.pos,r.total);
		now.textContent=p||!r.now?tx('prepNow'):'Checking: '+r.now;steps(p?'core':r.phase==='db'?'db':stepOf(r.now),false);
	}
	function begin(){
		run++;bad=0;busy(true);tabOn='found';flt='all';open={};last=null;rep.innerHTML='';ring.classList.remove('is-bad','is-ok','is-warn');ring.classList.add('is-run');
	}
	// The scan runs on the server. This only shows how far it is, and helps when the server cannot go on by itself.
	function loop(){var id=run;post('fwmss_scan_step',{view:1}).then(function(j){
		if(id!==run){return;}
		if(!j||!j.success){throw new Error(j&&j.data&&j.data.message?j.data.message:tx('lost'));}
		var r=j.data;bad=0;
		if(r.state==='running'){paint(r);setTimeout(function(){if(id===run){loop();}},r.wait?1500:50);return;}
		if(r.report){d.report=r.report;}
		if(r.state==='done'){run++;now.textContent='';show(d.report);}else{idle(r.state==='failed'?'Error: '+r.msg:tx('stopped'));}
	}).catch(function(e){if(id!==run){return;}if(++bad<5){setTimeout(function(){if(id===run){loop();}},3000);return;}idle('Error: '+e.message);});}
	go.addEventListener('click',function(){
		begin();paint({phase:'prep',pct:0});
		var id=run;post('fwmss_scan_start').then(function(j){if(id!==run){return;}if(!j||!j.success){throw new Error(j&&j.data&&j.data.message?j.data.message:'Could not start.');}paint(j.data);loop();}).catch(function(e){if(id===run){idle('Error: '+e.message);}});
	});
	halt.addEventListener('click',function(){
		halt.disabled=true;run++;
		post('fwmss_scan_stop').then(function(j){if(!j||!j.success){throw new Error(tx('lost'));}idle(tx('stopped'));go.focus();}).catch(function(e){halt.disabled=false;now.textContent='Error: '+e.message;loop();});
	});
	if(d.job&&d.job.state==='running'){begin();paint(d.job);loop();}
	else if(d.report&&d.report.time){show(d.report);}
	if(d.job&&d.job.state==='failed'&&d.job.msg){now.textContent='Error: '+d.job.msg;}
})();
/* Progress of a running scan on the other tabs of this plugin */
(function(){
	var el=document.getElementById('fwmss-run'),d=window.FWMSS;if(!el||!d||!d.scan){return;}
	var T=d.scan,b=el.querySelector('b'),s=el.querySelector('span'),bar=el.querySelector('.bar'),fill=bar.querySelector('i'),link=el.querySelector('a'),halt=el.querySelector('button'),tab=document.querySelector('.fwmss-tabs a[href*="tab=scan"]'),pc=null,bad=0,off=false;
	function tx(k,a,c){return String(T[k]||'').replace('%1$s',a).replace('%2$s',c);}
	function post(a){var fd=new FormData();fd.append('action',a);fd.append('nonce',d.nonce);return fetch(d.ajax,{method:'POST',credentials:'same-origin',body:fd}).then(function(r){return r.json();});}
	function badge(t){if(!tab){return;}if(!t){if(pc){pc.remove();pc=null;}return;}if(!pc){pc=document.createElement('span');pc.className='fwmss-pc';tab.appendChild(pc);}pc.textContent=t;}
	function running(r){var p=Math.round(r.pct);el.className='fwmss-run';el.hidden=false;b.textContent=tx('running',p+'%');s.textContent=r.phase==='prep'?T.prep:r.phase==='db'?T.dbNow:tx('files',r.pos,r.total);bar.hidden=false;fill.style.width=r.pct+'%';link.textContent=T.viewScan;halt.hidden=false;badge(p+'%');}
	function ended(n){badge('');if(!n){el.hidden=true;return;}el.className='fwmss-run '+n.cls;el.hidden=false;b.textContent=n.text;s.textContent='';bar.hidden=true;link.textContent=T.viewRes;halt.hidden=true;}
	function loop(){if(off){return;}post('fwmss_scan_step').then(function(j){
		if(off){return;}if(!j||!j.success){throw new Error();}bad=0;
		if(j.data.state==='running'){running(j.data);setTimeout(loop,j.data.wait?2000:50);}else{ended(j.data.note);}
	}).catch(function(){if(!off&&++bad<5){setTimeout(loop,4000);}});}
	halt.addEventListener('click',function(){halt.disabled=true;off=true;post('fwmss_scan_stop').then(function(j){halt.disabled=false;if(!j||!j.success){throw new Error();}ended(null);}).catch(function(){halt.disabled=false;off=false;loop();});});
	if(d.job&&d.job.state==='running'){running(d.job);loop();}else if(d.note){ended(d.note);}
})();
/* Copy button of the reCAPTCHA shortcode */
(function(){
	var b=document.getElementById('fwmss-copy');if(!b){return;}
	var label=b.textContent;
	b.addEventListener('click',function(){
		var text=b.getAttribute('data-copy');
		function done(){b.textContent=b.getAttribute('data-done');setTimeout(function(){b.textContent=label;},2000);}
		function old(){var i=document.createElement('textarea');i.value=text;i.style.position='fixed';i.style.opacity='0';document.body.appendChild(i);i.select();try{if(document.execCommand('copy')){done();}}catch(e){}i.remove();b.focus();}
		if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(text).then(done,old);}else{old();}
	});
})();
