include $(TOPDIR)/rules.mk

PKG_NAME:=nexora
NEXORA_PKG_VERSION?=1.0.0
PKG_VERSION:=$(NEXORA_PKG_VERSION)
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-or-later
PKG_LICENSE_FILES:=LICENSE NOTICE
PKG_MAINTAINER:=Nexora Contributors

# Static Go binaries must not be stripped by OpenWrt's sstrip/strip, which can
# corrupt ELF headers or Go runtime metadata sections.
STRIP:=:
RSTRIP:=:

include $(INCLUDE_DIR)/package.mk

# Optional prebuilt binary directory (used by CI/cross-build pipelines).
# When unset, Build/Compile cross-builds directly from the repo root using host Go.
NEXORA_DIST ?=
NEXORA_SRC  ?= $(abspath $(CURDIR)/../../..)

GO_ARCH_MAP = $(if $(filter aarch64,$(ARCH)),arm64,$(if $(filter x86_64,$(ARCH)),amd64,$(if $(filter i386,$(ARCH)),386,$(if $(filter arm,$(ARCH)),arm,$(if $(filter mipsel,$(ARCH)),mipsle,$(if $(filter mips,$(ARCH)),mips,$(if $(filter riscv64,$(ARCH)),riscv64,$(ARCH))))))))
GO_ARM_VER  = $(if $(findstring armv6,$(CPU_TYPE)),6,$(if $(findstring armv5,$(CPU_TYPE)),5,7))

define Package/nexora
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Nexora multi-egress, multi-path L3 aggregation daemon
  DEPENDS:=+kmod-tun +kmod-nf-conntrack +kmod-nft-core +kmod-nft-fib +kmod-nft-nat +nftables +ip-full +ca-bundle +jsonfilter +jshn
endef

define Package/nexora/description
  Nexora is a Layer-3 multi-egress, multi-path IPv4/IPv6 packet aggregation
  system for OpenWrt and Linux. It separates per-connection egress binding
  from per-packet WAN scheduling, with per-path congestion control, bounded
  reordering, finite ARQ recovery, and DPLPMTUD.
endef

define Package/nexora/conffiles
/etc/config/nexora
/etc/nexora/
endef

define Build/Prepare
	mkdir -p "$(PKG_BUILD_DIR)"
	if [ -f "$(NEXORA_SRC)/LICENSE" ]; then cp "$(NEXORA_SRC)/LICENSE" "$(PKG_BUILD_DIR)/LICENSE"; fi
	if [ -f "$(NEXORA_SRC)/NOTICE" ]; then cp "$(NEXORA_SRC)/NOTICE" "$(PKG_BUILD_DIR)/NOTICE"; fi
endef

define Build/Compile
	mkdir -p "$(PKG_BUILD_DIR)/bin"
	if [ -n "$(NEXORA_DIST)" ] && [ -x "$(NEXORA_DIST)/nexora-edge" ] && [ -x "$(NEXORA_DIST)/nexoractl" ]; then \
		cp "$(NEXORA_DIST)/nexora-edge" "$(PKG_BUILD_DIR)/bin/nexora-edge"; \
		cp "$(NEXORA_DIST)/nexoractl" "$(PKG_BUILD_DIR)/bin/nexoractl"; \
	else \
		[ -f "$(NEXORA_SRC)/go.mod" ] || { echo "error: NEXORA_SRC=$(NEXORA_SRC) does not contain go.mod (set NEXORA_DIST or NEXORA_SRC)" >&2; exit 1; }; \
		cd "$(NEXORA_SRC)" && \
		CGO_ENABLED=0 GOOS=linux GOARCH="$(GO_ARCH_MAP)" \
			$(if $(filter mips mipsel,$(ARCH)),GOMIPS=softfloat) \
			$(if $(filter arm,$(ARCH)),GOARM=$(GO_ARM_VER)) \
			go build -trimpath -ldflags "-s -w -X github.com/nexora-net/nexora/internal/version.Version=v$(PKG_VERSION)" \
			-o "$(PKG_BUILD_DIR)/bin/nexora-edge" ./cmd/nexora-edge && \
		CGO_ENABLED=0 GOOS=linux GOARCH="$(GO_ARCH_MAP)" \
			$(if $(filter mips mipsel,$(ARCH)),GOMIPS=softfloat) \
			$(if $(filter arm,$(ARCH)),GOARM=$(GO_ARM_VER)) \
			go build -trimpath -ldflags "-s -w -X github.com/nexora-net/nexora/internal/version.Version=v$(PKG_VERSION)" \
			-o "$(PKG_BUILD_DIR)/bin/nexoractl" ./cmd/nexoractl; \
	fi
endef

define Package/nexora/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config $(1)/etc/nexora $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bin/nexora-edge $(1)/usr/sbin/nexora-edge
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bin/nexoractl $(1)/usr/sbin/nexoractl
	$(INSTALL_BIN) ./files/nexora.init $(1)/etc/init.d/nexora
	$(INSTALL_CONF) ./files/nexora.config $(1)/etc/config/nexora
	$(INSTALL_BIN) ./files/nexora.hotplug $(1)/etc/hotplug.d/iface/95-nexora
endef

$(eval $(call BuildPackage,nexora))
