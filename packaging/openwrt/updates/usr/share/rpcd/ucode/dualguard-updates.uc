// Lets LuCI look for new versions of the DualGuard packages and install them.

'use strict';

import { access, glob, popen, readfile } from 'fs';

const PROG = '/usr/libexec/dualguard-updates';

function run(command) {
	const pipe = popen(command, 'r');
	const output = pipe?.read('all') ?? '';
	return { code: pipe ? pipe.close() : 255, output };
}

// Newest version of each package. Before the first check after a boot, nothing is available.
function versions(source) {
	const result = {};
	let list;
	try {
		list = json(run(`apk query ${source} --format json --fields name,version '*dualguard*' 2>/dev/null`).output);
	}
	catch (e) {
		return result;
	}
	for (let p in list) {
		const old = result[p.name];
		if (!old || trim(run(`apk version -t '${p.version}' '${old}' 2>/dev/null`).output) == '>')
			result[p.name] = p.version;
	}
	return result;
}

const methods = {
	status: {
		call: function() {
			const installed = versions('--installed'), available = versions('--available');
			const packages = map(sort(keys(installed)), name => ({
				name, installed: installed[name], available: available[name]
			}));
			let repository = false;
			for (let file in glob('/etc/apk/repositories', '/etc/apk/repositories.d/*.list'))
				repository ||= !!match(readfile(file) ?? '', /(^|\n)[^#\n]*dualguard[^\n]*\.adb/);
			return {
				packages, repository,
				checked: length(available) > 0,
				key: !!access('/etc/apk/keys/dualguard.pem'),
				busy: system('flock -n /var/run/dualguard-updates.lock true') != 0,
				log: run("logread -e 'dualguard-updates' 2>/dev/null | tail -n 20").output
			};
		}
	},

	check: {
		call: function() {
			const result = run('apk --wait 60 update 2>&1');
			return { code: result.code, output: result.output };
		}
	},

	// The update can restart rpcd, so nobody waits for it here.
	update: {
		call: function() {
			system(`${PROG} update </dev/null >/dev/null 2>&1 9>&- &`);
			return {};
		}
	}
};

return { 'luci.dualguard-updates': methods };
