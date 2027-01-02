#!/bin/bash
# Builds the Go part of the app, app/libs/core.aar. Needs Go and the Android SDK with
# the NDK in ANDROID_HOME. ABIS limits the processors, like android/amd64.
set -euo pipefail
cd "$(dirname "$0")"
export GOBIN=$PWD/build/bin PATH=$PWD/build/bin:$PATH
go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
mkdir -p app/libs
# Devices with memory pages of 16 KiB need the alignment.
# android/arm: many cheap phones run a 32-bit Android, even with a 64-bit processor.
gomobile bind -target "${ABIS:-android/arm64,android/arm,android/amd64}" -androidapi 29 \
	-javapkg io.github.majesgit.dualguard.core -trimpath \
	-ldflags '-s -w -extldflags=-Wl,-z,max-page-size=16384' \
	-o app/libs/core.aar github.com/majes-git/dualguard/mobile
