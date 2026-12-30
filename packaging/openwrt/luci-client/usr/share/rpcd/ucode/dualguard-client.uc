// Lets LuCI talk to the DualGuard client on this router.

'use strict';

import { access, popen } from 'fs';
import { cursor } from 'uci';

const CLIENT = '/usr/bin/dualguard';

// Everything else stays in the service, above all the text of the profiles.
const commands = [
	'import', 'remove', 'connect', 'disconnect', 'set_hardware', 'generate_hardware', 'register_hardware'
];

// Sends a request to the service, see ipc.Request in internal/ipc.
function api(request, language) {
	const lang = language == 'de' ? 'de' : 'en';
	const text = replace(sprintf('%J', request), "'", "'\\''");
	const pipe = popen(`LANG=${lang} ${CLIENT} api '${text}' 2>&1`, 'r');
	const output = pipe?.read('all') ?? '';
	pipe?.close();
	try {
		return json(output);
	}
	catch (e) {
		return { error: { code: 'other', message: replace(trim(output), /^dualguard: /, '') } };
	}
}

const methods = {
	status: {
		args: { language: 'en' },
		call: function(request) {
			const enabled = cursor().get('dualguard-client', 'client', 'enabled') != '0';
			if (!access('/var/run/dualguard.sock'))
				return { enabled, running: false };
			const answer = api({ command: 'hardware' }, request.args.language);
			return { enabled, running: !!answer.status, status: answer.status, hardware: answer.hardware };
		}
	},

	log: {
		args: { language: 'en' },
		call: function(request) {
			return { log: api({ command: 'log' }, request.args.language).log ?? [] };
		}
	},

	request: {
		args: { request: {}, language: 'en' },
		call: function(request) {
			if (!(request.args.request?.command in commands))
				return { error: { code: 'other', message: 'invalid request' } };
			const answer = api(request.args.request, request.args.language);
			return { error: answer.error, name: answer.name, ignored: answer.ignored };
		}
	}
};

return { 'luci.dualguard-client': methods };
