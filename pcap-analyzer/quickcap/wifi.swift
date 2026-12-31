import CoreWLAN
import Foundation

// Observe the active interface only. Some macOS versions redact the BSSID.
var sample: [String: Any] = ["wifi": "unknown"]
if let wifi = CWWiFiClient.shared().interface() {
    sample["interface"] = wifi.interfaceName
    if !wifi.powerOn() {
        sample["wifi"] = "off"
    } else if let channel = wifi.wlanChannel(), channel.channelNumber > 0 {
        sample["wifi"] = "associated"
        sample["channel"] = channel.channelNumber
        switch channel.channelBand {
        case .band2GHz: sample["band"] = "2.4"
        case .band5GHz: sample["band"] = "5"
        case .band6GHz: sample["band"] = "6"
        default: break
        }
        let signal = wifi.rssiValue()
        let noise = wifi.noiseMeasurement()
        if signal < 0 && signal > -127 { sample["signal"] = signal }
        if noise < 0 && noise > -127 { sample["noise"] = noise }
        sample["bssid"] = wifi.bssid()
    } else {
        sample["wifi"] = "no channel"
    }
}
print(String(decoding: try JSONSerialization.data(withJSONObject: sample), as: UTF8.self))
