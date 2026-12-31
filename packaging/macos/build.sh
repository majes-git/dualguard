#!/bin/bash
# Builds the macOS installer on a Mac: packaging/macos/build.sh VERSION
# Optional: APP_IDENTITY and PKG_IDENTITY name Developer ID certificates.
set -euo pipefail
cd "$(dirname "$0")/../.."
version=$1
id=io.github.majes-git.dualguard
root=dist/macos/root
app="$root/Applications/DualGuard.app"
helper="$root/Library/PrivilegedHelperTools/$id"
rm -rf dist/macos
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$root/Library/"{LaunchDaemons,LaunchAgents,PrivilegedHelperTools} dist/macos/obj

for arch in arm64 amd64; do
	GOOS=darwin GOARCH=$arch CGO_ENABLED=1 go build -trimpath -ldflags="-s -w -X github.com/majes-git/dualguard/internal/about.Version=$version" -o dist/macos/obj/dualguard-$arch ./cmd/dualguard
done
lipo -create -output "$helper" dist/macos/obj/dualguard-{arm64,amd64}
for arch in arm64 x86_64; do
	swiftc -O -swift-version 5 -target $arch-apple-macos12.0 -o dist/macos/obj/ui-$arch macos/Sources/*.swift
done
lipo -create -output "$app/Contents/MacOS/dualguard-ui" dist/macos/obj/ui-{arm64,x86_64}

iconset=dist/macos/obj/app.iconset
mkdir "$iconset"
for size in 16 32 128 256 512; do
	sips -z $size $size assets/app.png --out "$iconset/icon_${size}x$size.png" >/dev/null
	sips -z $((size * 2)) $((size * 2)) assets/app.png --out "$iconset/icon_${size}x$size@2x.png" >/dev/null
done
iconutil -c icns -o "$app/Contents/Resources/app.icns" "$iconset"

cp macos/Resources/* "$app/Contents/Resources/"
wireguard=$(go list -m -f '{{.Version}}' golang.zx2c4.com/wireguard)
wireguard=${wireguard##*-} # the commit
sed "s/@VERSION@/$version/; s/@WIREGUARD@/wireguard-go ${wireguard:0:8}/" packaging/macos/Info.plist >"$app/Contents/Info.plist"
cp packaging/macos/daemon.plist "$root/Library/LaunchDaemons/$id.plist"
cp packaging/macos/agent.plist "$root/Library/LaunchAgents/$id.ui.plist"
plutil -lint "$app/Contents/Info.plist" "$root"/Library/Launch*/*.plist

sign=(codesign --force --options runtime --sign "${APP_IDENTITY:--}")
[[ -n ${APP_IDENTITY:-} ]] && sign+=(--timestamp)
"${sign[@]}" --identifier $id "$helper"
"${sign[@]}" "$app"

# Without the first, the installer may update a copy of the app elsewhere. Without the
# second, it keeps an app with a higher version, but replaces the service.
pkgbuild --analyze --root "$root" dist/macos/obj/components.plist
plutil -replace 0.BundleIsRelocatable -bool NO dist/macos/obj/components.plist
plutil -replace 0.BundleIsVersionChecked -bool NO dist/macos/obj/components.plist
pkgbuild --root "$root" --component-plist dist/macos/obj/components.plist --scripts packaging/macos/scripts \
	--identifier $id --version "$version" --ownership recommended \
	${PKG_IDENTITY:+--sign "$PKG_IDENTITY"} "dist/dualguard_${version}_macos.pkg"
