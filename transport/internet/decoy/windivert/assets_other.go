//go:build windows && !amd64 && !386

package windivert

func driverAsset() (assetFile, bool) { return assetFile{}, false }
