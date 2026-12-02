#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
OPENWRT_DIR=$(cd -- "${SCRIPT_DIR}/.." && pwd)
REPO_ROOT=$(cd -- "${OPENWRT_DIR}/.." && pwd)

# shellcheck source=../versions.env
source "${OPENWRT_DIR}/versions.env"

BUILD_CACHE=${PASSWALL_BUILD_CACHE:-"${REPO_ROOT}/.cache/openwrt/${OPENWRT_VERSION}"}
DOWNLOAD_DIR="${BUILD_CACHE}/downloads"
SOURCE_DIR="${BUILD_CACHE}/sources"
DIST_DIR=${FIRMWARE_OUTPUT_DIR:-"${REPO_ROOT}/dist/openwrt/${OPENWRT_VERSION}"}
JOBS=${BUILD_JOBS:-$(nproc)}
case "${1:-}" in
	"") package_only=0 ;;
	--chinadns-only) package_only=1 ;;
	*) echo "Usage: $0 [--chinadns-only]" >&2; exit 2 ;;
esac

OPENWRT_DOWNLOAD_BASE="https://downloads.openwrt.org/releases/${OPENWRT_VERSION}/targets/${OPENWRT_TARGET}/${OPENWRT_SUBTARGET}"
SDK_NAME=${SDK_ARCHIVE%.tar.zst}
IMAGEBUILDER_NAME=${IMAGEBUILDER_ARCHIVE%.tar.zst}
SDK_DIR="${SOURCE_DIR}/${SDK_NAME}"
IMAGEBUILDER_DIR="${SOURCE_DIR}/${IMAGEBUILDER_NAME}"

require_command() {
	command -v "$1" >/dev/null 2>&1 || {
		echo "error: required command not found: $1" >&2
		exit 1
	}
}

download_verified() {
	local filename=$1
	local expected=$2
	local destination="${DOWNLOAD_DIR}/${filename}"

	if [ ! -f "${destination}" ]; then
		curl --fail --location --retry 3 --output "${destination}" \
			"${OPENWRT_DOWNLOAD_BASE}/${filename}"
	fi
	printf '%s  %s\n' "${expected}" "${destination}" | sha256sum --check --status || {
		echo "error: SHA-256 mismatch for ${filename}" >&2
		exit 1
	}
}

extract_once() {
	local archive=$1
	local directory=$2

	if [ ! -d "${directory}" ]; then
		tar --zstd --extract --file "${archive}" --directory "${SOURCE_DIR}"
	fi
}

# Exercise the SDK solver against the real APK and its offline target dependencies.
check_chinadns_package() (
	local test_root libc_dir apk
	local -a usermode=()
	if [ "$(id -u)" != 0 ]; then usermode=(--usermode); fi
	test_root=$(mktemp -d)
	trap 'rm -rf -- "${test_root}"' EXIT
	libc_dir="${SDK_DIR}/bin/targets/${OPENWRT_TARGET}/${OPENWRT_SUBTARGET}/packages"
	apk="${SDK_DIR}/staging_dir/host/bin/apk"
	"${apk}" --root "${test_root}" --arch "${OPENWRT_ARCH}" --initdb "${usermode[@]}" \
		--no-network --no-scripts --allow-untrusted add \
		"${libc_dir}"/libgcc1-[0-9]*.apk "${libc_dir}"/libc-[0-9]*.apk \
		"$1"
	"${apk}" --root "${test_root}" --no-network list --installed --providers chinadns-ng-any | \
		grep -Fq "chinadns-ng-${chinadns_version} "
	test -x "${test_root}/usr/bin/chinadns-ng"
	grep -Fxq '/usr/bin/chinadns-ng' "${test_root}/lib/apk/packages/chinadns-ng.list"
	python3 "${OPENWRT_DIR}/tests/test-chinadns-recovery.py" "${test_root}/usr/bin/chinadns-ng"
)

# This recipe applies only to the dedicated x86_64 SDK, not to other users of the LuCI feed.
install_chinadns_recipe() {
	local destination="${SDK_DIR}/package/chinadns-ng"
	local vanilla="${SDK_DIR}/package/feeds/passwall_packages/chinadns-ng"
	if [ -L "${vanilla}" ]; then unlink "${vanilla}"; fi
	mkdir -p "${destination}/patches"
	cp "${OPENWRT_DIR}/chinadns-ng/package.mk" "${destination}/Makefile"
	cp "${OPENWRT_DIR}/chinadns-ng/patches/100-backoff.patch" "${destination}/patches/"
}

copy_built_package() {
	local package=$1
	local candidate
	local package_file=''
	if [ "${package}" = chinadns-ng ]; then
		# The SDK indexes this local recipe in base. A reused feed can also contain
		# a vanilla resolver with the same name.
		package_file="${SDK_DIR}/bin/packages/${OPENWRT_ARCH}/base/${package}-${chinadns_version}.apk"
	else
		# Require the numeric version boundary; passwall-ezcnet shares passwall's prefix.
		while IFS= read -r -d '' candidate; do
			if [ -z "${package_file}" ] || [ "${candidate}" -nt "${package_file}" ]; then
				package_file=${candidate}
			fi
		done < <(find "${SDK_DIR}/bin/packages/${OPENWRT_ARCH}" -type f \
			-name "${package}-[0-9]*.apk" -print0)
	fi
	if [ ! -f "${package_file}" ]; then
		echo "error: SDK did not produce ${package}" >&2
		exit 1
	fi
	if [ "${package}" = chinadns-ng ]; then
		check_chinadns_package "${package_file}"
	fi
	if [ "${package_only:-0}" = 0 ]; then
		find "${IMAGEBUILDER_DIR}/packages" -maxdepth 1 -type f \
			-name "${package}-[0-9]*.apk" -delete
		cp -f "${package_file}" "${IMAGEBUILDER_DIR}/packages/"
	fi
	case "${package}" in
		chinadns-ng|luci-app-passwall|luci-app-passwall-ezcnet|luci-i18n-passwall-zh-cn|luci-theme-ezwrt)
			find "${DIST_DIR}" -maxdepth 1 -type f -name "${package}-[0-9]*.apk" -delete
			cp -f "${package_file}" "${DIST_DIR}/"
			;;
	esac
}

for command_name in curl find gawk git make nproc python3 sed sha256sum tar zstd autoconf automake libtoolize; do
	require_command "${command_name}"
done

mkdir -p "${DOWNLOAD_DIR}" "${SOURCE_DIR}" "${DIST_DIR}"
download_verified "${SDK_ARCHIVE}" "${SDK_SHA256}"
extract_once "${DOWNLOAD_DIR}/${SDK_ARCHIVE}" "${SDK_DIR}"
cd "${SDK_DIR}"
install_chinadns_recipe
chinadns_version=$(awk -F':=' '/^PKG_VERSION:=/{v=$2} /^PKG_RELEASE:=/{r=$2} END{print v "-r" r}' package/chinadns-ng/Makefile)
if [ "${package_only}" = 1 ]; then
	# The SDK already includes libc and its packaging tools. This package has no feed dependencies.
	printf '%s\n' 'CONFIG_PACKAGE_chinadns-ng=m' > .config
	make defconfig
	make -j"${JOBS}" package/chinadns-ng/compile
	copy_built_package chinadns-ng
	echo "Package written to ${DIST_DIR}/chinadns-ng-${chinadns_version}.apk"
	exit 0
fi
for command_name in gzip qemu-img sort xargs; do require_command "${command_name}"; done
download_verified "${IMAGEBUILDER_ARCHIVE}" "${IMAGEBUILDER_SHA256}"
extract_once "${DOWNLOAD_DIR}/${IMAGEBUILDER_ARCHIVE}" "${IMAGEBUILDER_DIR}"

gawk '!/^src-(git|link) passwall_(packages|plus) /' feeds.conf.default > feeds.conf.passwall-plus
printf 'src-git passwall_packages https://github.com/Openwrt-Passwall/openwrt-passwall-packages.git^%s\n' \
	"${PASSWALL_PACKAGES_COMMIT}" >> feeds.conf.passwall-plus
printf 'src-link passwall_plus %s\n' "${REPO_ROOT}" >> feeds.conf.passwall-plus
mv feeds.conf.passwall-plus feeds.conf.default
./scripts/feeds update base packages luci passwall_packages passwall_plus
# Xray 26.10 requires Go 1.27; 25.12.6's target package feeds stay unchanged.
git -C feeds/packages fetch --depth=1 --no-tags https://github.com/openwrt/packages.git \
	"${OPENWRT_GOLANG_COMMIT}"
git -C feeds/packages restore --source="${OPENWRT_GOLANG_COMMIT}" --worktree -- lang/golang
sed -i "s/^GO_DEFAULT_VERSION:=.*/GO_DEFAULT_VERSION:=${OPENWRT_GOLANG_VERSION}/" \
	feeds/packages/lang/golang/golang-values.mk
# Verify the exact security baseline rather than recording only the Go series.
grep -q "^GO_VERSION_PATCH:=${OPENWRT_GOLANG_PATCH_VERSION##*.}$" \
	"feeds/packages/lang/golang/golang${OPENWRT_GOLANG_VERSION}/Makefile"
grep -q "^PKG_VERSION:=${XRAY_VERSION}$" feeds/passwall_packages/xray-core/Makefile
# The feed scanner caches leaf Makefiles and can miss changes in included .mk files.
rm -rf -- feeds/packages.tmp
./scripts/feeds update -i packages
./scripts/feeds install -p packages golang "golang${OPENWRT_GOLANG_VERSION}"
./scripts/feeds install -a -p passwall_packages
./scripts/feeds install -p packages openvpn
./scripts/feeds install -f -p passwall_plus luci-app-passwall
./scripts/feeds install -f -p passwall_plus luci-app-passwall-ezcnet
./scripts/feeds install -f -p passwall_plus luci-theme-ezwrt

# Regenerate SDK dependency metadata after the host toolchain overlay.
rm -rf -- tmp
cp "${OPENWRT_DIR}/sdk.config" .config
make defconfig
make -j"${JOBS}" \
	package/chinadns-ng/compile \
	package/dns2socks/compile \
	package/ipt2socks/compile \
	package/microsocks/compile \
	package/tcping/compile \
	package/xray-core/compile \
	package/sing-box/compile \
	package/luci-app-passwall/compile \
	package/luci-app-passwall-ezcnet/compile \
	package/luci-theme-ezwrt/compile

copy_built_package chinadns-ng
copy_built_package dns2socks
copy_built_package ipt2socks
copy_built_package microsocks
copy_built_package tcping
copy_built_package xray-core
copy_built_package sing-box
copy_built_package luci-app-passwall
copy_built_package luci-app-passwall-ezcnet
copy_built_package luci-theme-ezwrt
copy_built_package luci-i18n-passwall-zh-cn

PACKAGE_LIST=$(gawk 'NF && $1 !~ /^#/ { printf "%s ", $1 }' "${OPENWRT_DIR}/packages.txt")

cd "${IMAGEBUILDER_DIR}"
make clean
make image \
	PROFILE=generic \
	FILES="${OPENWRT_DIR}/files" \
	PACKAGES="${PACKAGE_LIST}" \
	ROOTFS_PARTSIZE="${ROOTFS_PARTSIZE}"

TARGET_OUTPUT="${IMAGEBUILDER_DIR}/bin/targets/${OPENWRT_TARGET}/${OPENWRT_SUBTARGET}"
# GitHub release asset names are case-insensitive; publish only our final SHA256SUMS.
rm --force "${DIST_DIR}/sha256sums"
find "${TARGET_OUTPUT}" -maxdepth 1 -type f \
	\( -name '*.img.gz' -o -name '*.json' -o -name '*.manifest' \) \
	-exec cp --force --target-directory "${DIST_DIR}" {} +

make manifest PROFILE=generic PACKAGES="${PACKAGE_LIST}" > "${DIST_DIR}/packages.manifest"

for compressed_image in "${DIST_DIR}"/*-ext4-combined.img.gz "${DIST_DIR}"/*-ext4-combined-efi.img.gz; do
	[ -f "${compressed_image}" ] || continue
	raw_image="${BUILD_CACHE}/$(basename "${compressed_image}" .gz)"
	vmdk_image="${compressed_image%.img.gz}.vmdk"
	gzip --decompress --stdout "${compressed_image}" > "${raw_image}"
	qemu-img convert -f raw -O vmdk -o subformat=streamOptimized "${raw_image}" "${vmdk_image}"
	rm --force "${raw_image}"
done

cat > "${DIST_DIR}/build-info.txt" <<EOF
EzWrt firmware with PassWall Plus
OpenWrt: ${OPENWRT_VERSION} ${OPENWRT_REVISION}
Kernel: ${OPENWRT_KERNEL}
Target: ${OPENWRT_TARGET}/${OPENWRT_SUBTARGET} (${OPENWRT_ARCH})
PassWall packages feed: ${PASSWALL_PACKAGES_COMMIT}
Go build tooling: ${OPENWRT_GOLANG_COMMIT} (Go ${OPENWRT_GOLANG_PATCH_VERSION})
Xray: ${XRAY_VERSION}
PassWall Plus source: $(git -C "${REPO_ROOT}" rev-parse HEAD)
Rootfs partition: ${ROOTFS_PARTSIZE} MiB
EOF

grep -Fxq "chinadns-ng - ${chinadns_version}" "${DIST_DIR}/packages.manifest"
grep -q 'luci-app-passwall' "${DIST_DIR}/packages.manifest"
grep -q '^luci-app-passwall-ezcnet ' "${DIST_DIR}/packages.manifest"
grep -q '^luci-theme-ezwrt ' "${DIST_DIR}/packages.manifest"
grep -q 'openvpn-openssl' "${DIST_DIR}/packages.manifest"
grep -q 'xray-core' "${DIST_DIR}/packages.manifest"
grep -q 'sing-box' "${DIST_DIR}/packages.manifest"
if grep -Eq '(^| )miniupnpd|fullcone' "${DIST_DIR}/packages.manifest"; then
	echo 'error: forbidden Kwrt networking package found in manifest' >&2
	exit 1
fi

python3 "${SCRIPT_DIR}/release-manifest.py" "${DIST_DIR}"

(
	cd "${DIST_DIR}"
	find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\n' | sort | \
		xargs sha256sum > SHA256SUMS
)

echo "Firmware written to ${DIST_DIR}"
