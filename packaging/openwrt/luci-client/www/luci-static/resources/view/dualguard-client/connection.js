'use strict';
'require dom';
'require poll';
'require rpc';
'require ui';
'require view';

const language = (document.documentElement.lang || '').startsWith('de') ? 'de' : 'en';

const callStatus = rpc.declare({ object: 'luci.dualguard-client', method: 'status', params: [ 'language' ], expect: { '': {} } });
const callRequest = rpc.declare({ object: 'luci.dualguard-client', method: 'request', params: [ 'request', 'language' ], expect: { '': {} } });

// The service waits for the server for 20 seconds, or 35 with the way over TLS. LuCI
// would give up before that and hide the reason.
L.env.rpctimeout = Math.max(L.env.rpctimeout ?? 0, 60);

let state = {};

// E() takes a single string as HTML and the strings in an array as text. Names and
// messages come from others, so they must be in an array.

function request(command, values) {
	return callRequest({ command, ...values }, language).then(answer => {
		if (answer.error)
			throw new Error(answer.error.message);
		return answer;
	});
}

function fail(e) {
	const old = document.querySelector('.modal .dualguard-error');
	if (!old || !document.body.classList.contains('modal-overlay-active')) {
		ui.addTimeLimitedNotification?.(null, E('p', [ e.message ]), 10000, 'danger') ?? ui.addNotification(null, E('p', [ e.message ]), 'danger');
		return;
	}
	dom.content(old, [ e.message ]);
	old.style.display = '';
}

const button = (text, style, action, disabled) => E('button', {
	'class': 'btn cbi-button ' + (style ? 'cbi-button-' + style : ''),
	'click': ui.createHandlerFn(null, () => new Promise(resolve => resolve(action())).catch(fail)),
	'disabled': L.hasViewPermission() && !disabled ? null : true
}, text);

function row(title, content) {
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, title),
		E('div', { 'class': 'cbi-value-field' }, Array.isArray(content) ? content : [ content ])
	]);
}

// Shows a question. The action gets the values of the inputs by their names.
function ask(title, content, label, style, action) {
	const values = () => Object.fromEntries([ ...document.querySelectorAll('.modal [name]') ].map(i => [ i.name, i.type == 'checkbox' ? i.checked : i.value.trim() ]));
	const run = () => action(values()).then(() => { ui.hideModal(); return refresh(); });
	ui.showModal([ title ], [
		...content,
		E('div', { 'class': 'alert-message danger dualguard-error', 'style': 'display:none' }),
		E('div', { 'class': 'button-row' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ', button(label, style, run)
		])
	]);
	const first = document.querySelector('.modal input[type=text]');
	first?.focus();
	first?.addEventListener('keydown', e => { if (e.key == 'Enter') document.querySelector('.modal .button-row .cbi-button').click(); });
}

const codeInput = () => row(_('Code'), E('input', { 'name': 'code', 'type': 'text', 'class': 'cbi-input-text', 'inputmode': 'numeric', 'autocomplete': 'one-time-code' }));

const checkCode = code => /^\d{6,8}$/.test(code.replace(/\s/g, '')) ? Promise.resolve() : Promise.reject(new Error(_('Enter the code from the authenticator app.')));

function date(seconds) {
	return seconds ? new Date(seconds * 1000).toLocaleString(document.documentElement.lang || undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '-';
}

function refresh() {
	return callStatus(language).then(answer => {
		state = answer;
		dom.content(document.getElementById('dualguard-client'), content());
	});
}

// Connecting

function connect(name) {
	if (state.status.wireguard?.includes(name))
		return request('connect', { name }).then(refresh);
	ask(_('Connect %s').format(name), [
		E('p', _('The code is in the authenticator app that has scanned the QR code of this user.')),
		codeInput()
	], _('Connect'), 'action', ({ code }) => checkCode(code).then(() => request('connect', { name, code })));
}

// The names of the hardware keys that the server knows for a profile.
function keysOf(name) {
	const h = state.hardware;
	return (h.keys?.[name] ?? []).map(id => {
		const device = (h.devices ?? []).find(d => d.id == id);
		if (device)
			return device.name;
		const [ kind, serial ] = id.split(':');
		const text = ({ yubikey: 'YubiKey', esp32: 'ESP32', tpm: 'TPM' }[kind] ?? kind) + (serial ? ' ' + serial : '');
		return h.job?.running ? text : _('%s (not plugged in)').format(text);
	});
}

// Prefers the key that keeps the profile connected, then one that the server knows.
function keyFor(name) {
	const h = state.hardware, ready = id => (h.devices ?? []).some(d => d.ready && d.id == id);
	if (h.profile == name && (!h.key || ready(h.key)))
		return h.key;
	return h.keys?.[name]?.find(ready) ?? h.key;
}

const connectWithKey = name => request('connect', { name, mode: 'hardware', hardware: keyFor(name) }).then(refresh, e => { refresh(); throw e; });

function badge() {
	const [ text, color ] = {
		connected: [ _('connected'), '#2a7d3f' ],
		connecting: [ _('connecting'), '#b36b00' ],
		login_required: [ _('login required'), '#a33' ],
		interrupted: [ _('interrupted'), '#a33' ]
	}[state.status.state] ?? [ _('not connected'), '#777' ];
	return E('span', { 'class': 'ifacebadge', 'id': 'dualguard-state', 'style': 'border-color:' + color }, [ E('span', { 'style': 'color:' + color }, '● '), text ]);
}

function connection() {
	const s = state.status, up = !!s.server;
	return E('div', { 'class': 'cbi-section' }, [
		E('h3', _('Connection')),
		row(_('Status'), badge()),
		s.active ? row(_('Profile'), [ s.active ]) : '',
		s.notice ? row(_('Reason'), [ s.notice.message ]) : '',
		up ? row(_('Server'), [ s.server ]) : '',
		up ? row(_('Address'), [ (s.addresses ?? []).join(', ') ]) : '',
		up ? row(_('Networks through the VPN'), [ (s.routes ?? []).join(', ') ]) : '',
		up ? row(_('DNS servers of the VPN'), [ (s.dns ?? []).join(', ') || _('not in use, see the settings') ]) : '',
		up ? row(_('Received / sent'), '%1024.1mB / %1024.1mB'.format(s.rx, s.tx)) : '',
		up && s.expires ? row(_('Session ends'), date(s.expires)) : '',
		s.state != 'disconnected' ? E('p', {}, button(_('Disconnect'), 'reset', () => request('disconnect').then(refresh))) : ''
	]);
}

// Profiles

function addProfile() {
	const file = E('input', { 'type': 'file', 'accept': '.dgconf,.conf,text/plain' });
	ask(_('Add profile'), [
		E('p', _('Choose the file from the administrator of the VPN server. It ends in .dgconf, or in .conf for a common WireGuard server.')),
		row(_('File'), file)
	], _('Add'), 'add', () => {
		if (!file.files.length)
			throw new Error(_('Choose a file.'));
		return file.files[0].text().then(profile => request('import', { file: file.files[0].name, profile })).then(answer => {
			if (answer.ignored?.length)
				ui.addNotification(null, E('p', [ _('These settings of the profile are ignored: %s').format(answer.ignored.join(', ')) ]), 'warning');
		});
	});
}

function profiles() {
	const table = E('table', { 'class': 'table', 'id': 'dualguard-profiles' }, E('tr', { 'class': 'tr table-titles' },
		[ _('Name'), _('Server'), _('Hardware key'), _('Last connected'), '' ].map(title => E('th', { 'class': 'th' }, title))));
	const ready = (state.hardware.devices ?? []).some(d => d.ready);
	cbi_update_table(table, state.status.profiles.map(name => {
		const details = (state.status.details ?? []).find(d => d.name == name) ?? {};
		const active = state.status.active == name && state.status.state != 'login_required';
		return [
			name,
			details.endpoint ?? '-',
			E('span', [ keysOf(name).join(', ') || '-' ]),
			date(details.connected),
			E('div', {}, [
				button(_('Connect…'), 'action', () => connect(name), active), ' ',
				ready && !state.status.wireguard?.includes(name) ? button(_('Connect with hardware key'), '', () => connectWithKey(name), active) : '', ' ',
				button(_('Delete'), 'remove', () => ask(_('Delete %s?').format(name), [
					E('p', _('This also deletes its private key. To connect again, you need a new profile from the administrator of the server.'))
				], _('Delete'), 'negative', () => request('remove', { name })))
			])
		];
	}), E('em', _('There are no profiles yet.')));
	return E('div', { 'class': 'cbi-section' }, [
		E('h3', _('Profiles')),
		table,
		E('p', {}, button(_('Add profile…'), 'add', addProfile))
	]);
}

// Hardware keys

function createKey(d) {
	const yubikey = d.kind == 'yubikey';
	ask(_('New key in %s').format(d.name), [
		E('p', d.kind == 'tpm' ? _('The key is made inside the TPM and never leaves it. It is lost if somebody clears the TPM in the setup of the BIOS, and an update of the BIOS can do that too. Then set up a new one.') : _('The key is made inside the hardware and never leaves it. It works without a touch, as long as the hardware is plugged in.')),
		d.ready ? E('p', _('There is a key already. It stops working, and the new one has to be set up again.')) : '',
		d.warning ? E('p', { 'class': 'alert-message warning' }, [ d.warning ]) : '',
		yubikey ? row(_('Management key'), [
			E('input', { 'name': 'management', 'type': 'text', 'class': 'cbi-input-text', 'autocomplete': 'off' }),
			E('div', { 'class': 'cbi-value-description' }, _('Only if you have changed it for the PIV function of this YubiKey, in hexadecimal digits.'))
		]) : '',
		d.ready || d.warning ? row(_('Continue'), E('label', {}, [ E('input', { 'name': 'confirmed', 'type': 'checkbox' }), ' ', _('I understand that this cannot be undone.') ])) : ''
	], _('Create key'), 'action', ({ management, confirmed }) => {
		if (confirmed === false)
			throw new Error(_('Confirm that this cannot be undone.'));
		if (!/^([0-9a-f]{2})*$/i.test(management ?? ''))
			throw new Error(_('The management key must have hexadecimal digits.'));
		const key = btoa(String.fromCharCode(...(management ?? '').match(/../g)?.map(b => parseInt(b, 16)) ?? []));
		return request('generate_hardware', { hardware: d.id, allow: !!confirmed, key });
	});
}

function addKey(d) {
	if (state.status.state != 'connected')
		throw new Error(_('Connect a profile with a code to set up the key for it.'));
	ask(_('Set up %s').format(d.name), [
		E('p', [ _('%s then logs in with the hardware key by itself, also after a restart of the router.').format(state.status.active) ]),
		E('p', _('A new code confirms this. The one from the login does not work again, so wait for the next one.')),
		codeInput()
	], _('Set up'), 'action', ({ code }) => checkCode(code).then(() => request('register_hardware', { hardware: d.id, code })));
}

function hardware() {
	const h = state.hardware, s = state.status;
	const allowed = s.state == 'connected' && s.biometrics?.includes('hardware_key');
	const running = h.job?.running;
	const table = E('table', { 'class': 'table', 'id': 'dualguard-hardware' }, E('tr', { 'class': 'tr table-titles' },
		[ _('Hardware'), _('Serial number'), _('Status'), _('Profile'), '' ].map(title => E('th', { 'class': 'th' }, title))));
	cbi_update_table(table, (h.devices ?? []).map(d => [
		E('span', [ d.name ]),
		E('span', [ d.serial ?? '-' ]),
		E('span', [ d.error ?? (d.ready ? _('has a key') : _('no key yet')) ]),
		E('span', [ Object.keys(h.keys ?? {}).filter(name => h.keys[name].includes(d.id)).sort().join(', ') || '-' ]),
		E('div', {}, d.error ? (d.kind == 'esp32' ? E('a', { 'class': 'btn cbi-button', 'href': L.url('admin/vpn/dualguard-client/esp32') }, _('Write the firmware…')) : '') : [
			button(d.ready ? _('Replace key…') : _('Create key…'), d.ready ? '' : 'action', () => createKey(d)), ' ',
			d.ready ? button(_('Set up for the profile…'), 'action', () => addKey(d)) : ''
		])
	]), E('em', running ? _('A new key is being made. This can take a few minutes.') : _('No hardware key is plugged in.')));

	let hint = '';
	if ((h.devices ?? []).some(d => d.ready) && !h.profile) {
		if (s.state != 'connected')
			hint = _('Connect a profile with a code to set up the key for it.');
		else if (!allowed)
			hint = _('At the login, the server did not allow hardware keys for this user. It needs version 1.4.4 or newer and this command, where NAME is the user: %s').format('dualguard-server user 2fa NAME --allow hardware_key');
	}
	return E('div', { 'class': 'cbi-section' }, [
		E('h3', _('Hardware key')),
		E('div', { 'class': 'cbi-section-descr' }, _('With a YubiKey or an ESP32 that stays plugged in, or with the TPM in the router, it logs in by itself. Someone with a copy of the profile alone cannot.')),
		h.job?.error ? E('div', { 'class': 'alert-message danger' }, [ _('The last key was not made: %s').format(h.job.error.message) ]) : '',
		hint ? E('div', { 'class': 'alert-message notice' }, [ hint ]) : '',
		table,
		h.profile ? row(_('Stays connected'), [
			h.profile, h.paused ? ' (' + _('paused by Disconnect, until you connect again') + ')' : '', ' ',
			button(_('Turn off'), 'reset', () => request('set_hardware', {}).then(refresh))
		]) : ''
	]);
}

function content() {
	if (!state.running)
		return E('div', { 'class': 'alert-message warning' }, [
			E('p', state.enabled ? _('The client is not running. The system log shows why.') : _('The client is turned off in the settings.'))
		]);
	return E('div', {}, [ connection(), profiles(), hardware() ]);
}

return view.extend({
	load: () => callStatus(language),

	render(answer) {
		state = answer;
		poll.add(refresh, 3);
		return E([], [
			E('h2', _('DualGuard client')),
			E('div', { 'class': 'cbi-map-descr' }, _('Connects this router and the network behind it to a DualGuard server.')),
			E('div', { 'id': 'dualguard-client' }, content())
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
