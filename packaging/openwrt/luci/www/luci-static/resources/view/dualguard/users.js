'use strict';
'require dom';
'require poll';
'require rpc';
'require ui';
'require view';

const callStatus = rpc.declare({ object: 'luci.dualguard', method: 'status', expect: { '': {} } });
const callRequest = rpc.declare({ object: 'luci.dualguard', method: 'request', params: [ 'method', 'path', 'body' ], expect: { '': {} } });

const factors = [
	[ 'passkey', _('Passkeys in the browser') ],
	[ 'touch_id', 'Touch ID' ],
	[ 'windows_hello', 'Windows Hello' ],
	[ 'android_biometrics', _('Android biometrics') ],
	[ 'security_key', _('Security keys') ],
	[ 'hardware_key', _('Hardware keys without a touch') ]
];

const language = (document.documentElement.lang || '').startsWith('de') ? 'de' : 'en';

let state = {};

// E() takes a single string as HTML and the strings in an array as text. Names of
// computers and messages come from others, so they must be in an array.

// The messages that an administrator can cause, and the problems of the server.
function explain(message) {
	for (const [ pattern, text ] of [
		[ /^user "(.*)": already exists/, _('The user %s already exists.') ],
		[ /address (\S+) is used twice/, _('The address %s is already in use.') ],
		[ /address (\S+) is outside of the networks/, _('The address %s is outside of the networks of the VPN.') ],
		[ /^the user needs an (IPv\d) address/, _('The user also needs an %s address to reach the server.') ],
		[ /^the user needs an address/, _('Enter an address or auto.') ],
		[ /^auto needs a network/, _('auto is not possible, because the server only has single addresses. Enter an address or a network.') ],
		[ /address (\S+) is not possible/, _('The address %s is not possible.') ],
		[ /^(\S+) is not a network/, _('%s is not a network. The last part of the address must be 0.') ],
		[ /^"(.*?)" is not a valid address/, _('%s is not a valid address.') ],
		[ /^no free address/, _('There is no free address left.') ],
		[ /^not found|: not found$/, _('This user no longer exists.') ],
		[ /^without passkeys, these users cannot log in/, _('Without passkeys, this user could not log in, because there is no TOTP.') ],
		[ /^the server is not running/, _('The server is not running.') ],
		[ /^The program was replaced/, _('The program was replaced, but the old one is still running. Restart the server.') ],
		[ /^Changed settings only apply after a restart/, _('Changed settings only apply after a restart of the server.') ],
		[ /^The certificate (\S+) has expired/, _('The certificate %s has expired.') ],
		[ /^The certificate (\S+) expires soon/, _('The certificate %s expires soon.') ],
		[ /^There is no connection to the other server/, _('There is no connection to the other server. Changes and sessions reach it later.') ]
	]) {
		const found = message.match(pattern);
		if (found)
			return text.replace('%s', () => found[1] ?? '');
	}
	return message;
}

const userPath = (name, rest) => '/v1/users/' + encodeURIComponent(name) + (rest ?? '');

function request(method, path, body) {
	return callRequest(method, path, body ?? {}).then(answer => {
		if (answer.error)
			throw new Error(explain(answer.error));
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

const errorLine = () => E('div', { 'class': 'alert-message danger dualguard-error', 'style': 'display:none' });

const button = (text, style, action) => E('button', {
	'class': 'btn cbi-button ' + (style ? 'cbi-button-' + style : ''),
	'click': ui.createHandlerFn(null, () => new Promise(resolve => resolve(action())).catch(fail)),
	'disabled': L.hasViewPermission() ? null : true
}, text);

const closeButton = text => E('button', { 'class': 'btn', 'click': ui.hideModal }, text);

const buttons = children => E('div', { 'class': 'button-row' }, children);

function row(title, content) {
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, title),
		E('div', { 'class': 'cbi-value-field' }, Array.isArray(content) ? content : [ content ])
	]);
}

function date(value) {
	return value ? new Date(value).toLocaleString(document.documentElement.lang || undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '-';
}

function refresh() {
	return callStatus().then(answer => {
		state = answer;
		dom.content(document.getElementById('dualguard'), content());
	});
}

function download(name, text) {
	const link = E('a', { 'href': URL.createObjectURL(new Blob([ text ], { type: 'application/octet-stream' })), 'download': name });
	document.body.appendChild(link);
	link.click();
	link.remove();
	window.setTimeout(() => URL.revokeObjectURL(link.href), 10000);
}

function ask(title, text, label, style, action) {
	ui.showModal([ title ], [
		E('p', [ text ]),
		errorLine(),
		buttons([ closeButton(_('Cancel')), ' ', button(label, style, action) ])
	]);
}

const code = (png, text) => E('p', { 'style': 'text-align:center' },
	E('img', { 'src': 'data:image/png;base64,' + png, 'alt': text, 'style': 'max-width:100%; width:280px; image-rendering:pixelated' }));

// Shows a new profile, which the server does not keep.
function showAccess(title, access) {
	const parts = [];
	if (access.import)
		parts.push(
			E('p', _('The user scans this code with DualGuard, or imports the file there. It works once within 24 hours, and is only available now.')),
			code(access.qr, _('QR code with the one-time code')),
			E('p', {}, button(_('Download %s').format(access.file), 'action', () => download(access.file, access.import))));
	if (access.profile) {
		parts.push(
			E('p', access.wireguard
				? _('Scan this code with the WireGuard app, or import the file there. Whoever has one of them gets into the VPN.')
				: access.mode == 'basic'
				? _('Import this file in DualGuard. Whoever has it gets into the VPN. It is only available now, because the server does not keep the private key.')
				: _('Send the profile to the user over a secure channel. It is only available now, because the server does not keep the private key.')),
			access.qr ? code(access.qr, _('QR code for the WireGuard app')) : '',
			E('p', {}, button(_('Download %s').format(access.file), 'action', () => download(access.file, access.profile))));
	}
	if (access.totp_url) {
		parts.push(
			E('h5', _('Authenticator app')),
			E('p', _('The user scans this code with an authenticator app. Do not send it together with the profile.')),
			code(access.totp_qr, _('QR code for the authenticator app')),
			E('p', { 'style': 'word-break:break-all' }, [ _('Or type this secret:'), ' ', E('code', [ access.totp_url.match(/[?&]secret=([^&]*)/)?.[1] ?? '' ]) ]));
	}
	else if (access.mode == 'strong' && (access.profile || access.import))
		parts.push(E('p', _('This user has no TOTP and needs a link to add a passkey.')));
	parts.push(errorLine(), buttons([ closeButton(_('Close')) ]));
	ui.showModal([ title ], parts);
}

function addUser() {
	const name = new ui.Textfield('', { placeholder: 'max-laptop' });
	const addresses = new ui.Textfield('auto');
	const kinds = { totp: _('Codes from an authenticator app (TOTP)') };
	if (state.passkeys)
		kinds.passkey = _('Only passkeys');
	kinds.basic = _('Basic: DualGuard without a second factor');
	kinds.wireguard = _('WireGuard device without a second factor');
	const kind = new ui.Select('totp', kinds, { widget: 'select', sort: Object.keys(kinds) });
	const warning = E('div', { 'class': 'alert-message warning', 'style': 'display:none' },
		_('Whoever has the QR code, the file or the unlocked device gets into the VPN, until you disable or remove the user.'));
	const once = E('input', { 'type': 'checkbox', 'id': 'dualguard-once' });
	const onceRow = row(_('One-time code'), E('label', {}, [ once, ' ', _('The device makes its keys itself. Needs DualGuard 2.0.') ]));
	const kindNode = kind.render();
	kindNode.addEventListener('change', () => {
		warning.style.display = [ 'basic', 'wireguard' ].includes(kind.getValue()) ? '' : 'none';
		onceRow.style.display = kind.getValue() == 'wireguard' ? 'none' : '';
	});

	ui.showModal(_('Add user'), [
		row(_('Name'), [ name.render(), E('div', { 'class': 'cbi-value-description' }, _('Every device needs its own user, because a new login ends the old session.')) ]),
		row(_('Second factor'), kindNode),
		onceRow,
		row(_('Addresses'), [ addresses.render(), E('div', { 'class': 'cbi-value-description' }, _('An address, a network like 10.10.21.0/24 for the next free address in it, or auto for the next free ones of the server. Separate several with commas.')) ]),
		warning,
		errorLine(),
		buttons([ closeButton(_('Cancel')), ' ', button(_('Add'), 'positive', () => {
			const user = (name.getValue() ?? '').trim();
			if (!/^[A-Za-z0-9][A-Za-z0-9_.@-]*$/.test(user))
				throw new Error(_('The name can have letters, digits and _ . @ -'));
			const body = { name: user, language, addresses: (addresses.getValue() ?? '').split(/[\s,]+/).filter(a => a) };
			if (once.checked && kind.getValue() != 'wireguard')
				body.import_code = true;
			if ([ 'basic', 'wireguard' ].includes(kind.getValue()))
				body.mode = kind.getValue();
			else if (kind.getValue() == 'passkey')
				body.totp = false;
			return request('POST', '/v1/users', body).then(access => refresh().then(() => showAccess(_('User %s').format(user), access)));
		}) ])
	]);
}

// Runs a request and shows the user again.
const change = (name, method, path, body) => request(method, path, body).then(refresh).then(() => showUser(name));

function rules(u) {
	const selects = factors.map(([ factor, title ]) => {
		const value = u.forbid_2fa.includes(factor) ? 'forbid' : u.allow_2fa.includes(factor) ? 'allow' : '';
		// These need no person, so they are only for users with a rule.
		const optional = factor == 'hardware_key';
		const select = E('select', { 'class': 'cbi-input-select', 'data-factor': factor }, optional ? [
			E('option', { 'value': '' }, _('not allowed')),
			E('option', { 'value': 'allow' }, _('allowed'))
		] : [
			E('option', { 'value': '' }, state.forbid_2fa.includes(factor) ? _('like all: forbidden') : _('like all: allowed')),
			E('option', { 'value': 'allow' }, _('allowed')),
			E('option', { 'value': 'forbid' }, _('forbidden'))
		]);
		select.value = optional && value == 'forbid' ? '' : value;
		return row(title, optional ? [ select, E('div', { 'class': 'cbi-value-description' }, _('For a router or server that logs in by itself, with a YubiKey, an ESP32 or a TPM.')) ] : select);
	});
	return E('details', {}, [
		E('summary', _('Rules for second factors')),
		...selects,
		E('p', {}, button(_('Save rules'), 'save', () => {
			const lists = { forbid: [], allow: [] };
			for (const select of document.querySelectorAll('select[data-factor]'))
				if (select.value)
					lists[select.value].push(select.dataset.factor);
			return change(u.name, 'PATCH', userPath(u.name), { forbid_2fa: lists.forbid, allow_2fa: lists.allow });
		}))
	]);
}

function secondFactors(u) {
	const kinds = { touch_id: 'Touch ID', windows_hello: 'Windows Hello', android_biometrics: _('Android biometrics'), security_key: _('Security key'), hardware_key: _('Hardware key') };
	const rows = [];
	rows.push(row(_('Authenticator app'), u.totp ? [
		button(_('Show QR code'), '', () => request('GET', userPath(u.name, '/profile?language=' + language))
			.then(access => showAccess(_('User %s').format(u.name), { totp_url: access.totp_url, totp_qr: access.totp_qr }))), ' ',
		button(_('New secret…'), 'negative', () => ask(_('Create a new secret for %s?').format(u.name),
			_('The codes of the old one stop working at once and the session ends. The user has to scan the new QR code.'),
			_('Create'), 'negative', () => request('POST', userPath(u.name, '/totp'))
				.then(() => request('GET', userPath(u.name, '/profile?language=' + language)))
				.then(access => refresh().then(() => showAccess(_('User %s').format(u.name), { totp_url: access.totp_url, totp_qr: access.totp_qr })))))
	] : _('not set up')));
	if (state.passkeys || u.passkeys)
		rows.push(row(_('Passkeys'), [
			'%d '.format(u.passkeys),
			state.passkeys ? button(_('Create link'), '', () => request('POST', userPath(u.name, '/passkey-link')).then(answer => ui.showModal([ _('Passkey for %s').format(u.name) ], [
				E('p', _('The user adds a passkey on this page. The link works once, for 24 hours or until the server restarts. Send it over a secure channel.')),
				E('p', { 'style': 'word-break:break-all' }, E('code', [ answer.url ])),
				buttons([ closeButton(_('Close')) ])
			]))) : '', ' ',
			u.passkeys ? button(_('Delete passkeys…'), 'negative', () => ask(_('Delete the passkeys of %s?').format(u.name),
				_('The user can no longer log in with them.'), _('Delete'), 'negative', () => change(u.name, 'DELETE', userPath(u.name, '/passkeys')))) : ''
		]));
	for (const key of u.biometric_keys)
		rows.push(row(kinds[key.kind] ?? key.kind, [
			'%s, %s '.format(key.name, date(key.added)), key.yubikey ? _('(proven to be in a YubiKey)') + ' ' : '',
			button(_('Delete…'), 'negative', () => ask(_('Delete %s of %s?').format(kinds[key.kind] ?? key.kind, key.name),
				_('The user can no longer log in with it.'), _('Delete'), 'negative',
				() => change(u.name, 'DELETE', userPath(u.name, '/biometric-keys/' + encodeURIComponent(key.id)))))
		]));
	return rows;
}

function showUser(name) {
	const u = state.users?.find(user => user.name == name);
	if (!u)
		return ui.hideModal();
	ui.showModal([ _('User %s').format(name) ], [
		row(_('Addresses'), u.addresses.join(', ')),
		row(_('Status'), [ badge(u), ' ', u.logged_in ? button(_('End session'), '', () => change(name, 'DELETE', userPath(name, '/session'))) : '' ]),
		active(u) ? row(_('Connected from'), u.endpoint || '-') : '',
		active(u) ? row(_('Last handshake'), date(u.last_handshake)) : '',
		u.import_until ? row(_('One-time code'), _('not used yet, valid until %s').format(date(u.import_until))) : '',
		u.mode != 'strong' ? row(_('Second factor'), u.wireguard ? _('none, WireGuard device') : _('none, mode Basic')) : '',
		...(u.mode != 'strong' ? [] : [ ...secondFactors(u), rules(u) ]),
		errorLine(),
		buttons([
			closeButton(_('Close')), ' ',
			u.profile_stored ? [ button(_('Download profile'), '', () => request('GET', userPath(name, '/profile?language=' + language)).then(p => download(p.file, p.profile))), ' ' ] : '',
			u.enabled ? button(_('Disable…'), '', () => ask(_('Disable %s?').format(name),
				_('The session ends and the user cannot log in until you enable them again. The profile and the second factors stay.'),
				_('Disable'), 'negative', () => change(name, 'PATCH', userPath(name), { enabled: false })))
				: button(_('Enable'), 'positive', () => change(name, 'PATCH', userPath(name), { enabled: true })), ' ',
			button(_('Reset…'), 'negative', () => ask(_('Reset %s?').format(name),
				_('For a lost device: the session ends, and the old profile and all second factors stop working. The user gets a new profile and a new QR code.'),
				_('Reset'), 'negative', () => request('POST', userPath(name, '/reset'), { language, import_code: !!u.import_until }).then(access => refresh().then(() => showAccess(_('User %s').format(name), access))))), ' ',
			button(_('Remove…'), 'negative', () => ask(_('Remove %s?').format(name),
				_('The session ends and the profile stops working. This cannot be undone.'),
				_('Remove'), 'negative', () => request('DELETE', userPath(name)).then(refresh).then(ui.hideModal)))
		])
	]);
}

// A user can be logged in without being there, for example while the computer sleeps.
function active(u) {
	return u.connected || u.logged_in;
}

function badge(u) {
	const [ text, color ] = !u.enabled ? [ _('disabled'), '#a33' ]
		: u.connected ? [ _('connected'), '#2a7d3f' ]
		: u.logged_in ? [ _('logged in, not reachable'), '#b36b00' ]
		: [ _('not connected'), '#777' ];
	return E('span', { 'class': 'ifacebadge', 'style': 'border-color:' + color }, [ E('span', { 'style': 'color:' + color }, '● '), text ]);
}

function content() {
	if (!state.running)
		return E('div', { 'class': 'alert-message warning' }, [
			E('p', state.enabled ? _('The server is not running. The log shows why.') : _('The server is off. Enter the public address of this router in the settings and turn it on.')),
			E('p', {}, state.enabled
				? E('a', { 'class': 'btn', 'href': L.url('admin/vpn/dualguard/log') }, _('Log'))
				: E('a', { 'class': 'btn cbi-button-action', 'href': L.url('admin/vpn/dualguard/settings') }, _('Settings')))
		]);

	const table = E('table', { 'class': 'table', 'id': 'dualguard-users' }, E('tr', { 'class': 'tr table-titles' }, [
		_('Name'), _('Addresses'), _('Status'), _('Connected from'), _('Received / sent'), _('Session ends'), ''
	].map(title => E('th', { 'class': 'th' }, title))));
	cbi_update_table(table, state.users.map(u => [
		u.name,
		u.addresses.join(', '),
		badge(u),
		active(u) ? u.endpoint || '-' : '-',
		active(u) ? '%1024.1mB / %1024.1mB'.format(u.bytes_received, u.bytes_sent) : '-',
		u.wireguard ? _('never, WireGuard device') : u.mode == 'basic' ? _('never, mode Basic') : u.logged_in ? date(u.session_ends) : '-',
		button(_('Details…'), 'edit', () => showUser(u.name))
	]), E('em', _('There are no users yet.')));

	return E('div', {}, [
		state.problems.length ? E('div', { 'class': 'alert-message warning' }, state.problems.map(p => E('p', [ explain(p) ]))) : '',
		E('p', _('Version %s, WireGuard: %s, running since %s').format(state.version, state.wireguard, date(state.started))),
		table,
		E('p', {}, button(_('Add user…'), 'add', addUser))
	]);
}

return view.extend({
	load: () => callStatus(),

	render(answer) {
		state = answer;
		poll.add(refresh, 5);
		return E([], [
			E('h2', 'DualGuard'),
			E('div', { 'class': 'cbi-map-descr' }, _('WireGuard VPN with a second factor. Every user gets a profile for the DualGuard app and a QR code for an authenticator app.')),
			E('div', { 'id': 'dualguard' }, content())
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
