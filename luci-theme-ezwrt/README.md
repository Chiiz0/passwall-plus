# EzWrt

A LuCI theme for the dedicated EzWrt / PassWall Plus firmware, inspired by the
sidebar and card-based administration experience of Kwrt. EzWrt 2 is a dark
instrument console: a deep navy sidebar, a dot-lattice backdrop and a single
azure-to-cyan "beam" that marks whatever is live or selected. It ships a compact
navigation tree with a full menu path in the top bar, a branded sign-in screen
and a collapsible mobile menu. The appearance follows the system by default; the
top-bar button pins light or dark and remembers the choice in the browser.

The theme uses the pinned OpenWrt 25.12 Bootstrap CSS for LuCI widgets. Its header
and footer derive from the Apache-2.0 LuCI Bootstrap templates; authentication,
CSRF tokens, configuration apply/rollback and plugin forms stay in LuCI. All
assets are local; no remote fonts, images, analytics or runtime CDN are used.

The firmware selects EzWrt by default. Installing this theme separately registers
it in **System → System → Language and Style**, without switching the current
style. Bootstrap stays installed as a fallback. Removing EzWrt restores Bootstrap
if EzWrt was selected. The package does not modify network configuration.

The separate firmware overlay in `openwrt/files` sets the hostname and network
mapping. Build and test instructions are in `openwrt/README.md`.

Reference: [Kwrt](https://github.com/kiddin9/Kwrt).
Template foundation: [LuCI Bootstrap](https://github.com/openwrt/luci/tree/openwrt-25.12/themes/luci-theme-bootstrap).
