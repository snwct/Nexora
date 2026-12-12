include $(TOPDIR)/rules.mk

NEXORA_PKG_VERSION?=1.0.0
PKG_VERSION:=$(NEXORA_PKG_VERSION)
PKG_RELEASE:=1

LUCI_TITLE:=LuCI support for Nexora multi-egress aggregation
LUCI_DEPENDS:=+luci-base +nexora
LUCI_PKGARCH:=all

PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=Nexora Contributors

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
