'use strict';
'require form';
'require view';

return view.extend({
	render() {
		const m = new form.Map('dualguard-client', _('Settings of the DualGuard client'), _('Changes restart the client and end the connection. With a hardware key it comes back by itself.'));
		const s = m.section(form.NamedSection, 'client', 'client');

		let o = s.option(form.Flag, 'enabled', _('Turn on the client'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.DynamicList, 'domain', _('Domains in the VPN'), _('The router asks the DNS servers of the VPN for these names, and for those in the domains that come from the server. If all traffic goes through the VPN, they answer everything, but only these domains may have private addresses.'));
		o.datatype = 'hostname';
		o.placeholder = 'corp.example.com';

		return m.render().then(node => E([], [ node, E('p', {}, [
			_('Which part of the local network may use the VPN is up to the zone vpn under Network → Firewall. The other side cannot open connections to this network, because it sees only the address of the router.')
		]) ]));
	}
});
