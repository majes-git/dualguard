'use strict';
'require ui';
'require view';

const image = 'dualguard-client/dualguard-key-esp32c3.bin';

const address = name => new URL(L.resource(name), window.location).href;

// Text from outside goes into an array, because LuCI takes a string for HTML.
const text = s => [ String(s) ];

const problems = {
	image: _('The image on the router is damaged. Install the package luci-app-dualguard-client again.'),
	open: _('The port cannot be opened. Close other programs that use it. On Linux, your user also needs the right to use serial ports, on many systems through the group dialout.'),
	connect: _('The chip does not answer. Unplug the board, hold its button BOOT, plug it in again, release the button and start once more.'),
	chip: _('This board has another chip. The firmware works only on an ESP32-C3.'),
	write: _('Writing failed. Unplug the board, plug it in again and start once more. An existing key is not affected.')
};

return view.extend({
	async load() {
		const response = await fetch(address(image)).catch(() => null);
		if (!response?.ok)
			return null;
		// the flasher is a module of its own, which LuCI cannot load with "require"
		const flasher = await import(address('dualguard-client/flasher.js'));
		const data = new Uint8Array(await response.arrayBuffer());
		try {
			return { flasher, data, version: flasher.version(data) };
		}
		catch (e) {
			return null;
		}
	},

	async flash(files, button) {
		const { flasher, data } = files;
		let port;
		try {
			port = await navigator.serial.requestPort({ filters: flasher.filters });
		}
		catch (e) {
			return; // nothing chosen
		}

		const bar = E('div', { 'class': 'cbi-progressbar', 'title': '0 %' }, E('div', { 'style': 'width:0%' }));
		const state = E('p', {}, _('Connecting with the chip…'));
		const log = E('pre', { 'style': 'max-height:15em; overflow:auto; white-space:pre-wrap' });
		const details = E('details', {}, [ E('summary', {}, _('Details')), log ]);
		const close = E('button', { 'class': 'btn', 'disabled': 'disabled', 'click': ui.hideModal }, _('Close'));
		ui.showModal(_('Write the firmware'), [
			state, bar, details,
			E('div', { 'class': 'right' }, close)
		]);
		const warn = event => event.preventDefault();
		window.addEventListener('beforeunload', warn);
		button.disabled = true;
		try {
			await flasher.flash(port, data, part => {
				const percent = Math.floor(part * 100);
				state.textContent = _('Writing. Do not unplug the board.');
				bar.title = percent + ' %';
				bar.firstElementChild.style.width = percent + '%';
			}, line => log.append(line.replace(/\r/g, '').replace(/\n?$/, '\n')));
			bar.title = '100 %';
			bar.firstElementChild.style.width = '100%';
			state.textContent = _('Written. The chip restarts…');
			const info = await flasher.info(port);
			if (!info)
				state.textContent = _('The firmware is written, but the chip does not answer yet. Unplug the board and plug it into the router.');
			else if (info.key != '0')
				state.textContent = _('Firmware %s runs on the chip %s. The existing key is still there. Plug the board into the router.').format(info.version, info.serial);
			else
				state.textContent = _('Firmware %s runs on the chip %s. Plug the board into the router now and create the key there.').format(info.version, info.serial);
		}
		catch (e) {
			log.append(e.message + '\n');
			state.replaceChildren(E('strong', {}, problems[e.code] ?? text(e.message)));
			details.open = true;
		}
		finally {
			window.removeEventListener('beforeunload', warn);
			button.disabled = false;
			close.disabled = false;
		}
	},

	render(files) {
		const intro = [
			E('h2', _('ESP32-C3 as a hardware key')),
			E('div', { 'class': 'cbi-map-descr' }, _('A board with an ESP32-C3 can hold the key with which this router logs in to the VPN. The key is made in the chip and never leaves it, so copied files of the router are not enough for a login. Whoever has the board can use it, because it signs without a button or a PIN.'))
		];
		if (!files)
			return E([], intro.concat(E('div', { 'class': 'alert-message error' }, problems.image)));

		const secure = 'https://%s%s'.format(window.location.hostname.includes(':') && !window.location.hostname.startsWith('[') ? '[' + window.location.hostname + ']' : window.location.hostname, window.location.pathname);
		const button = E('button', { 'class': 'btn cbi-button-action important', 'click': ev => this.flash(files, ev.currentTarget) }, _('Choose the board and write…'));
		let writer = button;
		if (!window.isSecureContext)
			writer = E('div', { 'class': 'alert-message warning' }, [
				E('p', {}, _('Browsers allow access to USB boards only on pages with HTTPS. Open this page there and accept the certificate of the router:')),
				E('p', {}, E('a', { 'href': secure }, text(secure)))
			]);
		else if (!navigator.serial)
			writer = E('div', { 'class': 'alert-message warning' }, _('This browser cannot write to USB boards. Use Chrome or Edge on a computer, or download the image.'));

		return E([], intro.concat([
			E('div', { 'class': 'cbi-section' }, [
				E('h3', _('Write the firmware in the browser')),
				E('ol', { 'style': 'list-style:decimal' }, [
					E('li', {}, _('Plug the board into this computer, not into the router. It has to use the USB port of the chip itself, as most small boards do.')),
					E('li', {}, _('Choose “USB JTAG/serial debug unit” in the list of the browser. The program that is on the board now gets lost.')),
					E('li', {}, _('Plug the board into the router and create the key there. An update of the firmware keeps an existing key.'))
				]),
				E('p', {}, _('Firmware %s').format(files.version)),
				writer
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', _('Download the image')),
				E('p', {}, _('Another program can write it as well. It belongs at the address 0:')),
				E('pre', {}, text('esptool --chip esp32c3 write-flash 0x0 dualguard-key-esp32c3-%s.bin'.format(files.version))),
				E('a', { 'class': 'btn cbi-button', 'href': address(image), 'download': 'dualguard-key-esp32c3-%s.bin'.format(files.version) }, _('Download the image'))
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', _('What you should know')),
				E('ul', { 'style': 'list-style:disc' }, [
					E('li', {}, _('Writing the firmware changes nothing for good. Creating a key does: it burns a secret into the chip (eFuse), and there is room for 6 keys in the life of a chip.')),
					E('li', {}, _('The server cannot check that a key comes from such a chip, unlike with a YubiKey.')),
					E('li', {}, _('The ESP32-C3 is not a security chip like the one in a YubiKey. The manufacturer knows of attacks with laboratory equipment on a board in hand and has no remedy for them. If a board gets lost, block its user on the server.'))
				])
			])
		]));
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
