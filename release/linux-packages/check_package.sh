#!/bin/sh
# Checks a release .deb or .rpm with the distribution's own tools, then
# installs it, runs it and removes it.
#
# Usage: check_package.sh deb|rpm PACKAGE EXPECTED
#
# The release dry run runs this as root in Debian 10 for the .deb and in
# AlmaLinux 8 for the .rpm, with no network. EXPECTED is the folder that
# `cargo xtask release-artifact package-contents` writes from the verified
# release bundle. Before the package is installed, the script requires:
#
# - for the .deb: a control archive that holds only `control`, so no
#   maintainer scripts, triggers or conffiles; the package name, version,
#   architecture and libc `Depends` of `deb-fields`; and no other relation
#   field;
# - for the .rpm: the name, version, release and architecture of
#   `rpm-identity`; no scriptlets, scriptlet programs, triggers or file
#   triggers, by `rpm --scripts` and the like and also by header tag
#   number, because rpm 4.14 does not know the tags of later rpm versions,
#   such as `%preuntrans`; no Conflicts, Obsoletes, Recommends, Suggests,
#   Supplements or Enhances, and no `Provides` other than its own (the
#   `Requires` that rpmbuild writes are not checked); no file capabilities;
#   and no file flag other than documentation and license;
# - exactly the files and documentation directories of `entries`, with
#   their modes, owned by root, and no other entry except the directories of
#   `ancestors`.
#
# After the install it requires the SHA-256 of every file in `sha256sums`,
# runs the installed binary, and requires that removal deletes it.

set -eu

format="$1"
package="$2"
expected="$3"
work="$(mktemp -d)"

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

# Requires that two line lists hold the same lines, in any order.
same() {
  LC_ALL=C sort "$1" > "${work}/left"
  LC_ALL=C sort "$2" > "${work}/right"
  differences="$(LC_ALL=C comm -3 "${work}/left" "${work}/right")"
  if [ "${differences}" != "" ]; then
    printf '%s\n' "$3 differ. Lines only expected start at the margin, lines only found are indented:" "${differences}" >&2
    exit 1
  fi
}

# Requires that a command wrote nothing to the file $1.
none() {
  if [ -s "$1" ]; then
    cat "$1" >&2
    fail "$2"
  fi
}

# Removes the lines of `ancestors` from the entries found, then requires
# the entries of `entries`.
same_entries() {
  awk 'FNR == NR { ancestor[$0] = 1; next } !($0 in ancestor)' \
    "${expected}/ancestors" "$1" > "${work}/required"
  same "${expected}/entries" "${work}/required" "$2"
}

check_deb() {
  dpkg-deb --info "${package}"
  dpkg-deb --ctrl-tarfile "${package}" > "${work}/control.tar"
  tar -tf "${work}/control.tar" > "${work}/control-list"
  sed 's|^\./||; /^$/d' "${work}/control-list" > "${work}/control-members"
  printf 'control\n' > "${work}/control-expected"
  same "${work}/control-expected" "${work}/control-members" "Debian control archive members"
  dpkg-deb --field "${package}" Package Version Architecture Depends > "${work}/fields"
  same "${expected}/deb-fields" "${work}/fields" "Debian control fields"
  dpkg-deb --field "${package}" Pre-Depends Recommends Suggests Enhances Breaks \
    Conflicts Provides Replaces Built-Using Static-Built-Using > "${work}/relations"
  none "${work}/relations" "Debian package has relation fields other than Depends"

  dpkg-deb --fsys-tarfile "${package}" > "${work}/data.tar"
  tar -tvf "${work}/data.tar" > "${work}/data-names"
  tar --numeric-owner -tvf "${work}/data.tar" > "${work}/data-ids"
  awk 'BEGIN { bad = 0 }
    $2 != "0/0" { print "Debian package entry has a user or group other than 0: " $0; bad = 1 }
    END { exit bad }' "${work}/data-ids" >&2
  # `tar -tv` prints a user or group name when the entry has one, and its
  # number otherwise. A link has more than 6 fields, and a device has a
  # mode that no expected entry has.
  awk 'BEGIN { bad = 0 }
    NF != 6 || $2 !~ /^(root|0)\/(root|0)$/ {
      print "unexpected Debian package entry: " $0 > "/dev/stderr"
      bad = 1
      next
    }
    {
      path = $6
      sub(/^\.\//, "", path)
      sub(/\/$/, "", path)
    }
    (path == "" || path == ".") && $1 ~ /^d/ { next }
    { print $1, "root/root", "/" path }
    END { exit bad }' "${work}/data-names" > "${work}/entries"
  same_entries "${work}/entries" "Debian package entries"

  dpkg -i "${package}"
  check_installed
  dpkg -r rustleaks
}

# Requires that the main header of the package holds no tag that runs code,
# by number, with the Python of AlmaLinux 8.
check_rpm_tags() {
  /usr/libexec/platform-python -I - "${package}" <<'PYTHON'
import struct
import sys

# The RPM header tags that run code at install, erase, verify or
# transaction time, from rpmtag.h: scripts, their interpreters (*PROG),
# triggers and file triggers, by number.
SCRIPT_TAGS = {
    1023, 1024, 1025, 1026,  # PREIN, POSTIN, PREUN, POSTUN
    1065, 1066, 1079,  # TRIGGERSCRIPTS, TRIGGERNAME, VERIFYSCRIPT
    1085, 1086, 1087, 1088,  # PREINPROG, POSTINPROG, PREUNPROG, POSTUNPROG
    1091, 1092,  # VERIFYSCRIPTPROG, TRIGGERSCRIPTPROG
    1151, 1152, 1153, 1154,  # PRETRANS, POSTTRANS and their PROG tags
    5066, 5067, 5069,  # FILETRIGGERSCRIPTS, FILETRIGGERSCRIPTPROG, FILETRIGGERNAME
    5076, 5077, 5079,  # the same for transaction file triggers
    5104, 5105, 5106, 5107,  # PREUNTRANS, POSTUNTRANS and their PROG tags
}

with open(sys.argv[1], "rb") as package:
    data = package.read()
if data[:4] != b"\xed\xab\xee\xdb":
    sys.exit("not an RPM package")


def header(offset):
    """The tag numbers of the header at offset, and the offset after it."""
    if data[offset:offset + 4] != b"\x8e\xad\xe8\x01":
        sys.exit("no RPM header at byte %d" % offset)
    count, size = struct.unpack(">II", data[offset + 8:offset + 16])
    index = data[offset + 16:offset + 16 + 16 * count]
    if len(index) != 16 * count:
        sys.exit("the RPM header at byte %d is cut off" % offset)
    tags = [struct.unpack(">I", index[16 * i:16 * i + 4])[0] for i in range(count)]
    return tags, offset + 16 + 16 * count + size


# The lead is 96 bytes; the signature header is padded to 8 bytes.
_, end = header(96)
end += (8 - end % 8) % 8
tags, _ = header(end)
found = sorted(SCRIPT_TAGS.intersection(tags))
if found:
    sys.exit("RPM package has the script, interpreter or trigger tags %s" % found)
PYTHON
}

check_rpm() {
  rpm -qpi "${package}"
  check_rpm_tags
  rpm -qp --qf '%{NAME} %{VERSION} %{RELEASE} %{ARCH}\n' "${package}" > "${work}/identity"
  same "${expected}/rpm-identity" "${work}/identity" "RPM name, version, release and architecture"
  # Each of these aliases is one query format, so each needs its own call.
  for query in --scripts --triggers --filetriggers; do
    rpm -qp "${query}" "${package}" > "${work}/scripts"
    none "${work}/scripts" "RPM package has output for ${query}"
  done
  rpm -qp --qf '[Conflicts: %{CONFLICTNAME}\n][Obsoletes: %{OBSOLETENAME}\n][Recommends: %{RECOMMENDNAME}\n][Suggests: %{SUGGESTNAME}\n][Supplements: %{SUPPLEMENTNAME}\n][Enhances: %{ENHANCENAME}\n]' \
    "${package}" > "${work}/relations"
  none "${work}/relations" "RPM package has relations other than Provides and Requires"
  rpm -qp --qf '[%{PROVIDENAME}\n]' "${package}" > "${work}/provides"
  awk 'BEGIN { bad = 0 }
    $0 != "rustleaks" && substr($0, 1, 10) != "rustleaks(" { print "RPM package provides " $0; bad = 1 }
    END { exit bad }' "${work}/provides" >&2
  rpm -qp --qf '[%{FILECAPS}\n]' "${package}" > "${work}/capabilities"
  awk 'BEGIN { bad = 0 } $0 != "" { print "RPM package gives a file the capabilities " $0; bad = 1 }
    END { exit bad }' "${work}/capabilities" >&2

  # The flags 2 and 128 mark documentation and license files; any other
  # flag marks a configuration, ghost or other special file.
  rpm -qp --qf '[%{FILEFLAGS} %{FILEMODES:perms} %{FILEUSERNAME}/%{FILEGROUPNAME} %{FILENAMES}\n]' \
    "${package}" > "${work}/files"
  awk 'BEGIN { bad = 0 }
    NF != 4 || ($1 != 0 && $1 != 2 && $1 != 128 && $1 != 130) {
      print "unexpected RPM package entry: " $0 > "/dev/stderr"
      bad = 1
      next
    }
    { print $2, $3, $4 }
    END { exit bad }' "${work}/files" > "${work}/entries"
  same_entries "${work}/entries" "RPM package entries"

  rpm -i "${package}"
  check_installed
  rpm -e rustleaks
}

check_installed() {
  sha256sum --check --strict --quiet "${expected}/sha256sums"
  rustleaks --version
  printf '%s%s\n' 'string AWSToken = "AKIA' 'LALEMEL33243OLIB";' \
    | rustleaks stdin --redact --no-banner --exit-code=0 --report-format=json --report-path="${work}/smoke.json"
  grep -q REDACTED "${work}/smoke.json"
}

case "${format}" in
  deb) check_deb ;;
  rpm) check_rpm ;;
  *) fail "unknown package format ${format}" ;;
esac
test ! -e /usr/bin/rustleaks
test ! -e /usr/share/doc/rustleaks
rm -rf "${work}"
printf 'checked, installed and removed %s\n' "${package}"
