'use strict';
'require form';
'require poll';
'require rpc';
'require ui';
'require view';

const callStatus = rpc.declare({ object: 'luci.dualguard-updates', method: 'status' });
const callCheck = rpc.declare({ object: 'luci.dualguard-updates', method: 'check' });
const callUpdate = rpc.declare({ object: 'luci.dualguard-updates', method: 'update' });

const newer = p => p.available && p.available != p.installed;

function hint(status) {
	if (!status.repository)
		return _('The repository of DualGuard is not set up on this router, so there are no updates. The documentation has the commands for that.');
	if (!status.key)
		return _('The key of the repository is missing on this router: %s').format('/etc/apk/keys/dualguard.pem');
	if (status.busy)
		return _('Packages are being installed…');
	if (!status.checked)
		return _('The router has not looked for new versions since its last start.');
	return status.packages.some(newer) ? _('There is a new version.') : _('Everything is up to date.');
}

function show(status) {
	document.getElementById('dualguard-updates-hint').textContent = hint(status);
	document.getElementById('dualguard-updates-log').value = status.log.trim();
	document.getElementById('dualguard-updates-now').disabled = status.busy || !status.packages.some(newer);
	cbi_update_table('#dualguard-updates-packages', status.packages.map(p => [ p.name, p.installed, p.available ?? '–' ]));
}

// rpcd restarts during an update, so single requests can fail
const refresh = () => callStatus().then(show, () => {});

// LuCI enables a button again after its handler, so the state comes after that
const refreshLater = () => { window.setTimeout(refresh, 100); };

return view.extend({
	load: () => callStatus(),

	render(status) {
		const map = new form.Map('dualguard-updates', _('DualGuard updates'), _('New versions of the DualGuard packages come from their own repository. All other packages stay as they are.'));
		const s = map.section(form.NamedSection, 'updates', 'updates', _('Automatic updates'));
		s.addremove = false;
		let o = s.option(form.Flag, 'auto', _('Install updates automatically'), _('An update restarts the VPN, which interrupts connections for a moment.'));
		o.rmempty = false;
		o = s.option(form.Value, 'time', _('Time of day'), _('Every day at this time, in the time zone of the router.'));
		o.placeholder = '04:00';
		o.depends('auto', '1');
		o.retain = true;
		o.validate = (section, value) => !value || /^([01]\d|2[0-3]):[0-5]\d$/.test(value) || _('This must be a time such as 04:00.');

		const check = () => callCheck().then(result => {
			if (result.code)
				ui.addNotification(null, E('div', {}, [ E('p', {}, _('Not every repository is reachable.')), E('pre', {}, [ result.output ]) ]), 'warning');
			refreshLater();
		});
		const update = () => callUpdate().then(() => new Promise(done => window.setTimeout(done, 1000))).then(refreshLater);

		return map.render().then(settings => {
			poll.add(refresh, 5);
			window.setTimeout(() => show(status), 0);
			return E([], [
				settings,
				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Packages')),
					E('p', { 'id': 'dualguard-updates-hint' }),
					E('table', { 'class': 'table', 'id': 'dualguard-updates-packages' }, [
						E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th' }, _('Package')),
							E('th', { 'class': 'th' }, _('Installed')),
							E('th', { 'class': 'th' }, _('Available'))
						])
					]),
					E('p', {}, [
						E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, check) }, _('Check now')),
						' ',
						E('button', { 'class': 'btn cbi-button cbi-button-action important', 'id': 'dualguard-updates-now', 'click': ui.createHandlerFn(this, update) }, _('Update now'))
					])
				]),
				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Log')),
					E('textarea', { 'id': 'dualguard-updates-log', 'readonly': 'readonly', 'wrap': 'off', 'rows': 8, 'style': 'width:100%; font-family:monospace' })
				])
			]);
		});
	}
});
