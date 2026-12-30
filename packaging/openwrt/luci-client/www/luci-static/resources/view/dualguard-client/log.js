'use strict';
'require poll';
'require rpc';
'require view';

const language = (document.documentElement.lang || '').startsWith('de') ? 'de' : 'en';
const callLog = rpc.declare({ object: 'luci.dualguard-client', method: 'log', params: [ 'language' ], expect: { log: [] } });

function show(entries) {
	const area = document.getElementById('dualguard-client-log');
	const end = area.scrollTop + area.clientHeight >= area.scrollHeight - 5;
	area.value = entries.map(e => '%s  %s%s'.format(new Date(e.time).toLocaleString(document.documentElement.lang || undefined), e.profile ? e.profile + ': ' : '', e.text)).join('\n');
	if (end)
		area.scrollTop = area.scrollHeight;
}

return view.extend({
	load: () => callLog(language),

	render(entries) {
		poll.add(() => callLog(language).then(show), 5);
		window.setTimeout(() => show(entries), 0);
		return E([], [
			E('h2', _('Log of the DualGuard client')),
			E('div', { 'class': 'cbi-map-descr' }, _('Steps of the last connections since the start of the client.')),
			E('textarea', { 'id': 'dualguard-client-log', 'readonly': 'readonly', 'wrap': 'off', 'rows': 25, 'style': 'width:100%; font-family:monospace' })
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
