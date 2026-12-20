//go:build windows && amd64

package windivert

import _ "embed"

//go:embed assets/WinDivert64.sys
var sysBytes []byte

func driverAsset() (assetFile, bool) { return assetFile{"WinDivert64.sys", sysBytes}, true }
