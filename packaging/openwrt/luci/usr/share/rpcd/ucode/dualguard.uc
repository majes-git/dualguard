// Lets LuCI talk to the DualGuard server on this router.

'use strict';

import { access, popen } from 'fs';
import { cursor } from 'uci';

const SERVER = '/usr/bin/dualguard-server';

function quote(s) {
	return `'${replace(s, "'", "'\\''")}'`;
}

function run(command) {
	const pipe = popen(command, 'r');
	if (!pipe)
		return { code: 255, output: '' };
	const output = pipe.read('all') ?? '';
	return { code: pipe.close(), output };
}

// Answers with the JSON of the server, or with an object that has "error".
function api(method, path, body) {
	const words = [ SERVER, 'api', quote(method), quote(path) ];
	if (body)
		push(words, quote(sprintf('%J', body)));
	const result = run(join(' ', words) + ' 2>&1');
	if (result.code == 0 && trim(result.output) == '')
		return {};
	// after a refused request, the message for the terminal is in the last line
	const answer = split(result.output, '\n')[0];
	try {
		return json(answer);
	}
	catch (e) {
		return { error: replace(trim(result.output), /^dualguard-server: /, '') };
	}
}

const methods = {
	status: {
		call: function() {
			const enabled = cursor().get('dualguard', 'server', 'enabled') == '1';
			const running = !!access('/var/run/dualguard-server.sock') && system(`${SERVER} status >/dev/null 2>&1`) == 0;
			return running ? { enabled, running, ...api('GET', '/v1/status') } : { enabled, running };
		}
	},

	log: {
		call: function() {
			return { log: run("logread -e 'dualguard-server' 2>/dev/null | tail -n 500").output };
		}
	},

	// The server offers only the users here, neither files nor its own keys.
	request: {
		args: { method: 'GET', path: '/v1/users', body: {} },
		call: function(request) {
			const method = request.args.method, path = request.args.path, body = request.args.body;
			if (!(method in [ 'GET', 'POST', 'PATCH', 'DELETE' ]) || substr(path, 0, 4) != '/v1/')
				return { error: 'invalid request' };
			return api(method, path, length(body) ? body : null);
		}
	}
};

return { 'luci.dualguard': methods };
