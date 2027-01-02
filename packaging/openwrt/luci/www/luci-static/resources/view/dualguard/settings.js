'use strict';
'require form';
'require validation';
'require view';

const networks = (section, value) => {
	if (!value)
		return true;
	const parts = value.split('/');
	const max = validation.parseIPv4(parts[0]) ? 32 : validation.parseIPv6(parts[0]) ? 128 : 0;
	return parts.length == 2 && max && /^\d+$/.test(parts[1]) && +parts[1] <= max || _('This must be an address with a prefix length, such as 10.99.0.1/24.');
};

const duration = (section, value) => !value || /^(\d+h)?(\d+m)?(\d+s)?$/.test(value) || _('This must be a duration such as 12h or 30m.');

return view.extend({
	render() {
		const map = new form.Map('dualguard', _('DualGuard settings'), _('Changes restart the server. Existing sessions go on.'));
		const s = map.section(form.NamedSection, 'server', 'server');
		s.addremove = false;
		s.tab('general', _('General'));
		s.tab('factors', _('Second factors'));
		s.tab('basic', _('Devices without a second factor'), _('These settings are for the modes Basic and WireGuard. Without an entry, the devices get the same as all users.'));
		s.tab('tls', _('TLS'));
		s.tab('advanced', _('Advanced'));
		let o;

		o = s.taboption('general', form.Flag, 'enabled', _('Turn on the server'));
		o.rmempty = false;

		o = s.taboption('general', form.Value, 'endpoint', _('Public address'), _('Name or address under which the clients reach this router from the Internet, without a port. It is part of every profile.'));
		o.datatype = 'host';
		o.placeholder = 'vpn.example.com';
		o.validate = function(section, value) {
			return value || this.section.formvalue(section, 'enabled') != '1' ? true : _('The server needs this address.');
		};

		o = s.taboption('general', form.Value, 'issuer', _('Name in the authenticator app'));
		o.placeholder = 'VPN';
		o.validate = (section, value) => /[#\n:]/.test(value ?? '') ? _('The characters # and : are not allowed.') : true;

		o = s.taboption('general', form.DynamicList, 'address', _('Networks of the VPN'), _('Address of the router in the VPN with the prefix length. The clients get the other addresses. With a single address like 10.10.20.1/32, each user can have any address. Existing users keep theirs.'));
		o.validate = networks;
		o.rmempty = false;

		o = s.taboption('general', form.DynamicList, 'route', _('Networks for the clients'), _('The clients send traffic for these networks through the VPN. 0.0.0.0/0 and ::/0 stand for everything. Without them, only the listed networks go through the VPN.'));
		o.validate = networks;
		o.rmempty = false;

		o = s.taboption('general', form.DynamicList, 'dns', _('DNS servers for the clients'), _('The address of the router in the VPN is right for the DNS server of the router. If this is empty, the clients keep their own.'));
		o.datatype = 'ipaddr("nomask")';

		o = s.taboption('general', form.DynamicList, 'dns_domain', _('Domains for these DNS servers'), _('The clients ask these DNS servers only for names in these domains, and their own ones for the others. If this is empty, or if all traffic goes through the VPN, they ask them for everything.'));
		o.datatype = 'hostname';
		o.placeholder = 'corp.example.com';

		o = s.taboption('general', form.Value, 'session_lifetime', _('Length of a session'), _('After this time, the users have to log in again.'));
		o.placeholder = '12h';
		o.validate = duration;

		o = s.taboption('general', form.Flag, 'open_firewall', _('Open the ports in the firewall'), _('Lets in the ports of the VPN from the zone wan. What the VPN users may reach is up to the zone dualguard under Network → Firewall: by default the local network and the Internet, but not the router itself.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('factors', form.Flag, 'passkeys', _('Passkeys in the browser'), _('Needs a domain and a certificate for it, see the tab TLS. The users add passkeys after a login with a code.'));

		o = s.taboption('factors', form.Value, 'web_url', _('Page for passkeys'), _('Without an entry, this is the public address. Passkeys belong to this domain. After a change, all users need new ones.'));
		o.placeholder = 'https://vpn.example.com';
		o.depends('passkeys', '1');
		o.validate = (section, value) => !value || /^https:\/\/[^\/:\s]*[a-z][^\/:\s]*$/i.test(value) || _('This must be like https://vpn.example.com, without a port.');

		o = s.taboption('factors', form.MultiValue, 'forbid_2fa', _('Forbidden second factors'), _('Single users can have other rules. Codes from the authenticator app are always allowed.'));
		o.value('passkey', _('Passkeys in the browser'));
		o.value('touch_id', 'Touch ID');
		o.value('windows_hello', 'Windows Hello');
		o.value('android_biometrics', _('Android biometrics'));
		o.value('security_key', _('Security keys'));

		o = s.taboption('factors', form.Flag, 'require_tpm', _('Windows Hello only with a TPM'), _('The computer must prove that its key is in a TPM.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('factors', form.Flag, 'require_yubikey', _('Hardware keys only in a YubiKey'), _('The certificate of Yubico must prove that the key was made in a YubiKey. An ESP32 or TPM cannot do that. Which users may use hardware keys is up to their rules.'));
		o.rmempty = false;

		o = s.taboption('basic', form.DynamicList, 'basic_address', _('Networks for the devices'), _('With auto, the devices get addresses from these networks, and the other users do not.'));
		o.validate = networks;
		o.placeholder = '10.99.1.0/24';

		o = s.taboption('basic', form.DynamicList, 'basic_allow', _('Allowed destinations'), _('The devices reach only these addresses and networks through the VPN, and the DNS servers. Without an entry, only the firewall limits them.'));
		o.datatype = 'ipaddr';
		o.placeholder = '10.20.0.15';

		o = s.taboption('basic', form.DynamicList, 'basic_route', _('Networks for the clients'), _('Without an entry, these are the allowed destinations, or else the networks for all clients. WireGuard devices need a new file after a change.'));
		o.datatype = 'ipaddr';

		o = s.taboption('basic', form.DynamicList, 'basic_dns', _('DNS servers for the clients'));
		o.datatype = 'ipaddr("nomask")';

		o = s.taboption('basic', form.DynamicList, 'basic_dns_domain', _('Domains for these DNS servers'), _('Only for the mode Basic, because the WireGuard app does not know this.'));
		o.datatype = 'hostname';

		o = s.taboption('tls', form.Flag, 'fallback', _('VPN over TLS'), _('For clients in networks that block UDP. They then use TCP port 443.'));

		o = s.taboption('tls', form.Value, 'web_port', _('Local port'), _('The web interface of the router usually has port 443. The firewall therefore forwards port 443 of the public address to this port.'));
		o.datatype = 'port';
		o.placeholder = '8446';

		o = s.taboption('tls', form.Value, 'tls_cert', _('Certificate'), _('File with the certificate and its chain, for example from the package acme. If this is empty, the server gets a certificate for passkeys from Let’s Encrypt and accepts their terms of service.'));
		o.datatype = 'file';
		o.placeholder = '/etc/ssl/acme/vpn.example.com.fullchain.crt';

		o = s.taboption('tls', form.Value, 'tls_key', _('Private key'));
		o.datatype = 'file';
		o.placeholder = '/etc/ssl/acme/vpn.example.com.key';
		o.validate = function(section, value) {
			return !value == !this.section.formvalue(section, 'tls_cert') || _('The certificate and the key belong together.');
		};

		o = s.taboption('advanced', form.Value, 'port', _('Port of the VPN'), 'UDP');
		o.datatype = 'port';
		o.placeholder = '51820';

		o = s.taboption('advanced', form.Value, 'login_port', _('Port for the login'), _('UDP. It is part of every profile.'));
		o.datatype = 'port';
		o.placeholder = '51821';
		o.validate = function(section, value) {
			return (value || '51821') != (this.section.formvalue(section, 'port') || '51820') || _('Both ports must differ.');
		};

		o = s.taboption('advanced', form.Value, 'mtu', 'MTU');
		o.datatype = 'range(576, 9000)';
		o.placeholder = '1420';

		o = s.taboption('advanced', form.Value, 'key_renewal', _('Renewal of the post-quantum key'));
		o.placeholder = '10m';
		o.validate = duration;

		o = s.taboption('advanced', form.Flag, 'client_commands', _('Allow scripts of the clients'), _('Clients may run the commands that their own administrators have entered on their computers.'));

		o = s.taboption('advanced', form.Value, 'client_metric', _('Metric on Windows'), _('With 100, other networks usually come first, for example for DNS.'));
		o.datatype = 'range(1, 9999)';

		o = s.taboption('advanced', form.Flag, 'api', _('REST API'), _('For other programs that manage the users. It needs a certificate, and a token from “dualguard-server token add NAME”. The firewall does not open the port to the Internet.'));

		o = s.taboption('advanced', form.Value, 'api_port', _('Port of the REST API'), 'TCP');
		o.datatype = 'port';
		o.placeholder = '8444';
		o.depends('api', '1');

		return map.render();
	}
});
