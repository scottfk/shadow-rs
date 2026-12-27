# Copyright 1999-2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v2
# 20261204 - Created by Claude (claude.ai, Anthropic) - scottfk
# 20261208 - Pin by masking sys-apps/shadow::gentoo instead of a version - Claude - scottfk
# 20261211 - Reflow a comment line over 120 chars (pkgcheck) - Claude - scottfk
# 20261216 - Update to sys-apps/shadow-4.20.5 (Gentoo changed only the version) - Claude - scottfk

# sys-apps/shadow 4.20.5 with its setuid and setgid programs replaced by
# shadow-rs's (a strict-compatibility Rust port, built live from git): passwd,
# chsh, chfn, newgrp (and sg, its link), gpasswd, newuidmap, newgidmap and
# chage.  Everything else is sys-apps/shadow-4.20.5, built and installed as
# that ebuild does it: useradd and friends, login, vipw, libsubid, the man
# pages, login.defs and the PAM files.  The known differences from C are in
# /usr/share/doc/${PF}/shadow-rs/{QUIRKS,SECURITY}.md.  shadow-rs ports 4.20.5
# only; keep Gentoo's builds out with a package.mask of
# sys-apps/shadow::gentoo.  To go back to C, remove that mask, then
# emerge -1 =sys-apps/shadow-4.20.5, or from a binary package made with
# quickpkg: emerge -1K --getbinpkg=n =sys-apps/shadow-4.20.5 (a quickpkg is
# unsigned: with FEATURES=binpkg-request-signature, add
# FEATURES=-binpkg-request-signature for this emerge).

EAPI=8

MY_P="shadow-4.20.5"
# shadow-rs's Cargo.lock: update together.
CRATES="libc@0.2.191"
RUST_MIN_VER="1.88.0"

inherit cargo git-r3 libtool pam user-info

DESCRIPTION="Utilities to deal with user accounts (shadow-rs setuid programs)"
HOMEPAGE="https://github.com/scottfk/shadow-rs https://github.com/shadow-maint/shadow"

EGIT_REPO_URI="https://github.com/scottfk/shadow-rs.git"
SRC_URI="
	https://github.com/shadow-maint/shadow/releases/download/4.20.5/${MY_P}.tar.xz
	${CARGO_CRATE_URIS}
"
S="${WORKDIR}/${MY_P}"
# The shadow-rs checkout.
RS="${WORKDIR}/shadow-rs"
EGIT_CHECKOUT_DIR="${RS}"

LICENSE="BSD GPL-2"
# Dependent crate licenses.
LICENSE+=" || ( Apache-2.0 MIT )"
# Subslot is for libsubid's SONAME.
SLOT="0/6"
IUSE="acl audit nls pam selinux skey split-usr su systemd"
# shadow-rs ports the programs as built with PAM and without audit, SELinux,
# S/Key, logind (systemd) or translations; su comes from util-linux there.
REQUIRED_USE="pam !audit !nls !selinux !skey !split-usr !su !systemd"
# The differential tests need the C build, user namespaces and strace.
RESTRICT="test"

COMMON_DEPEND="
	acct-group/shadow
	virtual/libcrypt:=
	acl? ( sys-apps/acl:= )
	pam? ( sys-libs/pam:= )
	!<sys-libs/glibc-2.38
"
DEPEND="
	${COMMON_DEPEND}
	acl? ( sys-apps/attr )
	kernel_linux? ( >=sys-kernel/linux-headers-4.14 )
"
RDEPEND="
	${COMMON_DEPEND}
	pam? ( >=sys-auth/pambase-20150213 )
"
BDEPEND="
	app-arch/xz-utils
	sys-devel/gettext
"

pkg_setup() {
	# This replaces cargo.eclass's pkg_setup.
	rust_pkg_setup
}

src_unpack() {
	cargo_src_unpack
	git-r3_src_unpack
}

src_prepare() {
	default
	elibtoolize
}

set_login_opt() {
	local comment="" opt=${1} val=${2}
	if [[ -z ${val} ]]; then
		comment="#"
		sed -i \
			-e "/^${opt}\>/s:^:#:" \
			etc/login.defs || die
	else
		sed -i -r \
			-e "/^#?${opt}\>/s:.*:${opt} ${val}:" \
			etc/login.defs || die
	fi
	local res=$(grep "^${comment}${opt}\>" etc/login.defs)
	einfo "${res:-Unable to find ${opt} in etc/login.defs}"
}

src_configure() {
	local myeconfargs=(
		# Negate new upstream default of disabling for now
		--enable-lastlog
		--disable-static
		$(use_with kernel_linux btrfs)
		# Use bundled replacements for readpassphrase and freezero
		--without-libbsd
		--without-group-name-max-length
		--without-tcb
		--with-bcrypt
		--with-yescrypt
		$(use_enable nls)
		$(use_enable systemd logind)
		$(use_with acl)
		$(use_with audit)
		$(use_with elibc_glibc nscd)
		$(use_with pam libpam)
		$(use_with selinux)
		$(use_with skey)
		$(use_with su)
	)

	econf "${myeconfargs[@]}"

	set_login_opt CREATE_HOME yes
	# Comment out login.defs options that pam hates
	local opts=(
		CHFN_AUTH
		CONSOLE
		ENV_HZ
		ENVIRON_FILE
		FAILLOG_ENAB
		FTMP_FILE
		LASTLOG_ENAB
		MAIL_CHECK_ENAB
		MOTD_FILE
		NOLOGINS_FILE
		OBSCURE_CHECKS_ENAB
		PASS_ALWAYS_WARN
		PASS_CHANGE_TRIES
		PASS_MIN_LEN
		PORTTIME_CHECKS_ENAB
		QUOTAS_ENAB
		SU_WHEEL_ONLY
	)
	local opt sed_args=()
	for opt in "${opts[@]}"; do
		set_login_opt ${opt}
		sed_args+=( -e "/^#${opt}\>/b pamnote" )
	done
	sed_args+=(
		-e 'b exit'
		-e ': pamnote; i# NOTE: This setting should be configured via /etc/pam.d/ and not in this file.'
		-e ': exit'
	)
	sed -i "${sed_args[@]}" etc/login.defs || die

	pushd "${RS}" >/dev/null || die
	cargo_src_configure
	popd >/dev/null || die
}

src_compile() {
	default

	pushd "${RS}" >/dev/null || die
	cargo_src_compile -p shadow \
		--bin passwd --bin chsh --bin chfn --bin newgrp --bin gpasswd \
		--bin newuidmap --bin newgidmap --bin chage
	popd >/dev/null || die
}

src_install() {
	emake DESTDIR="${D}" suidperms=4755 install

	# shadow-rs's programs over C's (sg stays a link to newgrp).
	local p
	for p in passwd chsh chfn newgrp gpasswd newuidmap newgidmap chage; do
		[[ -e ${ED}/usr/bin/${p} ]] || die "no C ${p} to replace"
		rm "${ED}/usr/bin/${p}" || die
		exeinto /usr/bin
		doexe "${RS}/$(cargo_target_dir)/${p}"
	done
	fperms 4755 /usr/bin/{passwd,chsh,chfn,newgrp,gpasswd,newuidmap,newgidmap}

	fowners :shadow /usr/bin/chage
	fperms u-s,g+s /usr/bin/chage

	# 4.9 regression: https://github.com/shadow-maint/shadow/issues/389
	emake DESTDIR="${D}" -C man install

	find "${ED}" -name '*.la' -type f -delete || die

	insinto /etc
	doins etc/login.defs

	# needed for 'useradd -D'
	insopts -m0600
	insinto /etc/default
	doins "${FILESDIR}"/default/useradd

	local x
	for x in chsh chfn ; do
		newpamd "${FILESDIR}"/pam.d-include/passwd ${x}
	done

	# Remove manpages that pam will install for us
	# and/or don't apply when using pam
	find "${ED}"/usr/share/man -type f \
		'(' -name 'limits.5*' -o -name 'suauth.5*' ')' \
		-delete

	# Remove pam.d files provided by pambase.
	rm "${ED}"/etc/pam.d/{login,passwd} || die

	# Remove manpages that are handled by other packages
	find "${ED}"/usr/share/man -type f -name getspnam.3 -delete || die
	find "${ED}"/usr/share/man -type f -name su.1 -delete || die

	dodoc README doc/HOWTO doc/README.limits
	docinto shadow-rs
	dodoc "${RS}"/{README,QUIRKS,SECURITY}.md
}

pkg_postinst() {
	# Missing entries from /etc/passwd can cause odd system blips.
	# See bug #829872.
	if ! pwck -r -q -R "${EROOT:-/}" &>/dev/null ; then
		ewarn "Running 'pwck' returned errors. Please run it manually to fix any errors."
	fi

	local group=shadow

	if [[ -n ${ROOT} ]]; then
		# Resolve to a group id using ${ROOT}/etc/passwd
		group=$(egetent group shadow | cut -d: -f3)
		if [[ -n ${group} ]]; then
			chgrp "${group}" "${EROOT}"/usr/bin/{chage,expiry} &&
			chmod g+s "${EROOT}"/usr/bin/{chage,expiry}
		fi
	fi

	# Enable shadow groups.
	if [[ ! -f "${EROOT}"/etc/gshadow ]] ; then
		if grpck -r -R "${EROOT:-/}" 2>/dev/null ; then
			grpconv -R "${EROOT:-/}"
			if [[ -n ${group} ]]; then
				chgrp "${group}" "${EROOT}"/etc/gshadow &&
				chmod g+r "${EROOT}"/etc/gshadow
			fi
		else
			ewarn "Running 'grpck' returned errors. Please run it by hand, and then"
			ewarn "run 'grpconv' afterwards!"
		fi
	fi

	[[ ! -f "${EROOT}"/etc/subgid ]] &&
		touch "${EROOT}"/etc/subgid
	[[ ! -f "${EROOT}"/etc/subuid ]] &&
		touch "${EROOT}"/etc/subuid

	elog "passwd, chsh, chfn, newgrp/sg, gpasswd, newuidmap, newgidmap and"
	elog "chage are now shadow-rs's. Their known differences from C are in"
	elog "${EROOT}/usr/share/doc/${PF}/shadow-rs/{QUIRKS,SECURITY}.md*."
	elog "To go back, remove any package.mask of sys-apps/shadow::gentoo and"
	elog "emerge the C release: emerge -1 =sys-apps/shadow-4.20.5"
	elog "(or emerge -1K --getbinpkg=n =sys-apps/shadow-4.20.5 from a quickpkg,"
	elog "with FEATURES=-binpkg-request-signature if binary packages must be signed)."
}
