include $(TOPDIR)/rules.mk

PKG_NAME:=chinadns-ng
PKG_VERSION:=2025.08.09
PKG_RELEASE:=2
PKG_LICENSE:=AGPL-3.0-only
PKG_LICENSE_FILES:=LICENSE

SOURCE_REVISION:=23af4b1b924fd06c67997fe35840ec7f8064ca31
PKG_SOURCE:=$(PKG_NAME)-$(SOURCE_REVISION).tar.gz
PKG_SOURCE_URL:=https://codeload.github.com/zfl9/chinadns-ng/tar.gz
PKG_SOURCE_URL_FILE:=$(SOURCE_REVISION)
PKG_HASH:=c5403a9f57acc042eabe1a17a6021ec50a1b9113fbd5802f8ac698a2dbf7ce16
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(SOURCE_REVISION)

ZIG_VERSION:=0.10.1
CHINADNS_ZIG_HOST_ARCH?=$(shell uname -m)
PKG_PREPARED_DEPENDS:=CHINADNS_ZIG_HOST_ARCH
ZIG_ARCHIVE:=zig-linux-$(CHINADNS_ZIG_HOST_ARCH)-$(ZIG_VERSION).tar.xz
ZIG_HASH:=6699f0e7293081b42428f32c9d9c983854094bd15fee5489f12c4cf4518cc380
ZIG_ARM_HASH:=db0761664f5f22aa5bbd7442a1617dd696c076d5717ddefcc9d8b95278f71f5d
WOLFSSL_VERSION:=5.8.2
WOLFSSL_ARCHIVE:=wolfssl-$(WOLFSSL_VERSION)-stable.tar.gz
WOLFSSL_HASH:=3ef126e3466e2f8f6ebb62b916a7f8fb26c6709dbdf2b63a167759f2fdb53068

include $(INCLUDE_DIR)/package.mk

define Download/chinadns_zig
  FILE:=$(ZIG_ARCHIVE)
  URL:=https://ziglang.org/download/$(ZIG_VERSION)
  HASH:=$(if $(filter aarch64,$(CHINADNS_ZIG_HOST_ARCH)),$(ZIG_ARM_HASH),$(ZIG_HASH))
endef
$(eval $(call Download,chinadns_zig))

define Download/chinadns_wolfssl
  FILE:=$(WOLFSSL_ARCHIVE)
  URL:=https://codeload.github.com/wolfSSL/wolfssl/tar.gz/refs/tags
  URL_FILE:=v$(WOLFSSL_VERSION)-stable
  HASH:=$(WOLFSSL_HASH)
endef
$(eval $(call Download,chinadns_wolfssl))

# OpenWrt adds @chinadns-ng-any automatically. Declaring it twice makes apk
# reject the package because the versioned and unversioned providers conflict.
define Package/chinadns-ng
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=IP Addresses and Names
  TITLE:=ChinaDNS-NG DNS forwarder
  URL:=https://github.com/zfl9/chinadns-ng
  DEPENDS:=@x86_64
endef

$(STAMP_PREPARED): $(DL_DIR)/$(ZIG_ARCHIVE) $(DL_DIR)/$(WOLFSSL_ARCHIVE)

define Build/Prepare
	$(call Build/Prepare/Default)
	mkdir -p $(PKG_BUILD_DIR)/host-zig $(PKG_BUILD_DIR)/dep
	tar -xJf $(DL_DIR)/$(ZIG_ARCHIVE) --strip-components=1 -C $(PKG_BUILD_DIR)/host-zig
	$(CP) $(DL_DIR)/$(WOLFSSL_ARCHIVE) $(PKG_BUILD_DIR)/dep/wolfssl-$(WOLFSSL_VERSION).tar.gz
endef

define Build/Compile
	cd $(PKG_BUILD_DIR) && ./host-zig/zig test src/TcpBackoff.zig
	cd $(PKG_BUILD_DIR) && GIT_CEILING_DIRECTORIES="$(BUILD_DIR)" ./host-zig/zig build -Dtarget=x86_64-linux-musl -Dcpu=x86_64 -Dwolfssl -Dlto -Dname=chinadns-ng
endef

define Package/chinadns-ng/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/zig-out/bin/chinadns-ng $(1)/usr/bin/chinadns-ng
endef

$(eval $(call BuildPackage,chinadns-ng))
