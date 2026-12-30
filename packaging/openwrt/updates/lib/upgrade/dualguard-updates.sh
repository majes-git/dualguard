# Part of sysupgrade: notes the DualGuard packages for the first start of the new image.

dualguard_updates_list() { # CONFFILES
	local dir=/etc/dualguard-updates
	mkdir -p $dir
	# after an earlier upgrade, some can still be missing
	{
		echo dualguard-updates
		/usr/libexec/dualguard-updates packages
		cat $dir/pending 2>/dev/null
	} | sort -u >$dir/packages
	echo $dir/packages >>"$1"
}

sysupgrade_init_conffiles="$sysupgrade_init_conffiles dualguard_updates_list"
