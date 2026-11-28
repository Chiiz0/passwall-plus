'use strict';
'require baseclass';
'require request';
'require ui';

return baseclass.extend({
	__init__: function() {
		if (!L.env.sessionid) return;
		var checking = false, timer;
		var refresh = function() {
			if (checking || document.hidden) return;
			checking = true;
			clearTimeout(timer);
			request.get(L.url('admin/services/passwall/pending_changes'), { cache: false }).then(function(res) {
				if (!res.ok) return;
				var pending = res.json();
				[['passwall', 'settings', _('PassWall: saved, not applied')],
				 ['passwall_server', 'server', _('PassWall server: saved, not applied')]].forEach(function(entry) {
					var id = entry[0], indicator = id + '-pending';
					if (pending[id]) {
						ui.showIndicator(indicator, entry[2], function() {
							location.href = L.url('admin/services/passwall', entry[1]);
						}, 'active');
					} else {
						ui.hideIndicator(indicator);
					}
					document.querySelectorAll('[data-passwall-pending="' + id + '"]').forEach(function(el) {
						el.hidden = !pending[id];
					});
				});
				if (pending.passwall || pending.passwall_server) timer = setTimeout(refresh, 5000);
			}).catch(function() {}).finally(function() { checking = false; });
		};
		window.addEventListener('focus', refresh);
		document.addEventListener('visibilitychange', refresh);
		refresh();
	}
});
