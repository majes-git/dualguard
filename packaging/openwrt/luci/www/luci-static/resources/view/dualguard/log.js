'use strict';
'require poll';
'require rpc';
'require view';

const callLog = rpc.declare({ object: 'luci.dualguard', method: 'log', expect: { log: '' } });

let lines = [];

function show() {
	const area = document.getElementById('dualguard-log');
	const filter = document.getElementById('dualguard-filter').value.toLowerCase();
	const end = area.scrollTop + area.clientHeight >= area.scrollHeight - 5;
	area.value = lines.filter(line => line.toLowerCase().includes(filter)).join('\n');
	if (end)
		area.scrollTop = area.scrollHeight;
}

function split(log) {
	lines = log.split('\n').filter(line => line).map(line => line.replace(/ \S+\.\S+ dualguard-server(\[\d+\])?:/, ' '));
}

return view.extend({
	load: () => callLog(),

	render(log) {
		split(log);
		poll.add(() => callLog().then(text => { split(text); show(); }), 5);
		const node = E([], [
			E('h2', _('DualGuard log')),
			E('div', { 'class': 'cbi-map-descr' }, _('Logins, refused attempts and messages of the server from the system log, which starts anew after a reboot of the router.')),
			E('p', {}, E('input', { 'id': 'dualguard-filter', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('Filter, for example a user'), 'input': show })),
			E('textarea', { 'id': 'dualguard-log', 'readonly': 'readonly', 'wrap': 'off', 'rows': 25, 'style': 'width:100%; font-family:monospace' })
		]);
		window.setTimeout(() => { show(); const area = document.getElementById('dualguard-log'); area.scrollTop = area.scrollHeight; }, 0);
		return node;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
