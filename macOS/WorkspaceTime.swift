import Foundation
import SwiftUI
import Virtualization

extension MachineSettings {
    var zone: TimeZone {
        timeZoneID.flatMap(TimeZone.init(identifier:)) ?? .autoupdatingCurrent
    }

    var uses24Hours: Bool {
        switch clock {
        case .twelve: return false
        case .twentyFour: return true
        case .system:
            let cycle = Locale.autoupdatingCurrent.hourCycle
            return cycle == .zeroToTwentyThree || cycle == .oneToTwentyFour
        }
    }

    func time(at date: Date) -> String {
        let formatter = DateFormatter()
        formatter.timeZone = zone
        if clock == .system {
            formatter.locale = .autoupdatingCurrent
            formatter.timeStyle = .short
        } else {
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.dateFormat = uses24Hours ? "HH:mm" : "h:mm a"
        }
        return formatter.string(from: date)
    }
}

struct WorkspaceClock: View {
    let settings: MachineSettings

    var body: some View {
        TimelineView(.everyMinute) { context in
            Text(settings.time(at: context.date)).monospacedDigit()
                .help("控制端时钟 · \(settings.zone.identifier)")
        }
    }
}

final class GuestTimeMedia {
    private let directory: URL
    private let image: URL

    init(settings: MachineSettings) throws {
        let zone = settings.zone.identifier
        guard TimeZone(identifier: zone) != nil,
              zone.range(of: #"^[A-Za-z0-9_+./:-]+$"#, options: .regularExpression) != nil else {
            throw LabError("无法在客机中使用该时区。")
        }
        let files = FileManager.default
        directory = files.temporaryDirectory.appending(path: "AnchorTime-\(UUID())", directoryHint: .isDirectory)
        image = directory.appending(path: "Time.dmg")
        let source = directory.appending(path: "AnchorTime", directoryHint: .isDirectory)
        try files.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        do {
            try files.createDirectory(at: source, withIntermediateDirectories: false)
            let script = Self.command(zone: zone, use24: settings.uses24Hours, networkTime: settings.networkTime)
            let command = source.appending(path: "应用时间设置.command")
            try Data(script.utf8).write(to: command, options: .withoutOverwriting)
            try files.setAttributes([.posixPermissions: 0o755], ofItemAtPath: command.path)
            let builder = Process()
            builder.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
            builder.arguments = ["makehybrid", "-quiet", "-hfs", "-o", image.path, source.path]
            builder.standardInput = FileHandle.nullDevice
            try builder.run()
            builder.waitUntilExit()
            guard builder.terminationStatus == 0 else {
                throw LabError("无法制作时间设置盘。可取消勾选，在客机「系统设置 → 通用 → 日期与时间」手动设置。")
            }
        } catch {
            try? files.removeItem(at: directory)
            throw error
        }
    }

    deinit { try? FileManager.default.removeItem(at: directory) }

    func attach(to configuration: VZVirtualMachineConfiguration) throws {
        let disk = try VZDiskImageStorageDeviceAttachment(url: image, readOnly: true)
        configuration.storageDevices.append(VZUSBMassStorageDeviceConfiguration(attachment: disk))
        try configuration.validate()
    }

    private static func command(zone: String, use24: Bool, networkTime: Bool?) -> String {
        let choice = networkTime.map { $0 ? "开启（需联网）" : "关闭" } ?? "不变"
        let sync = networkTime.map { "/usr/bin/sudo /usr/sbin/systemsetup -setusingnetworktime \($0 ? "on" : "off")" } ?? ""
        return """
        #!/bin/zsh -f
        set -eu
        if [[ $(/usr/sbin/sysctl -n hw.model) != VirtualMac* ]]; then
            echo '此工具只能在 macOS 虚拟机内运行。'
            exit 1
        fi
        echo '客机时区：\(zone) · 时钟：\(use24 ? 24 : 12) 小时制 · 网络自动校时：\(choice)。不会修改主机。'
        read 'answer?输入 y 确认，其他键取消：'
        [[ "$answer" == y ]] || exit 0
        /usr/bin/sudo /usr/sbin/systemsetup -settimezone '\(zone)'
        \(sync)
        /usr/bin/defaults write NSGlobalDomain AppleICUForce24HourTime -bool \(use24)
        /usr/bin/defaults write NSGlobalDomain AppleICUForce12HourTime -bool \(!use24)
        echo '请检查「系统设置 → 通用 → 日期与时间」。自动时区可能覆盖设置，时钟格式可能需要重新登录。'
        """
    }
}
