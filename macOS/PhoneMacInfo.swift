import Darwin
import Foundation

enum MacInfoCollector {
    static func collect() -> [String: String] {
        let report = output("/usr/sbin/system_profiler", [
            "SPHardwareDataType", "SPiBridgeDataType", "SPSoftwareDataType", "-json", "-timeout", "1"
        ], limit: 8192, milliseconds: 1250)
        var fields = report.map(profile) ?? [:]
        if let status = output("/usr/bin/fdesetup", ["status"], limit: 512, milliseconds: 450) {
            fields["fileVault"] = fileVault(status)
        }
        return fields
    }

    private static func output(_ path: String, _ arguments: [String], limit: Int, milliseconds: Int) -> Data? {
        let deadline = DispatchTime.now() + .milliseconds(milliseconds)
        let task = Process()
        task.executableURL = URL(fileURLWithPath: path)
        task.arguments = arguments
        task.environment = ["LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        task.standardInput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        let pipe = Pipe()
        task.standardOutput = pipe
        let finished = DispatchSemaphore(value: 0)
        task.terminationHandler = { _ in finished.signal() }
        guard (try? task.run()) != nil else { return nil }
        defer {
            if task.isRunning { task.terminate() }
            try? pipe.fileHandleForReading.close()
        }

        var descriptor = pollfd(fd: pipe.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
        var buffer = [UInt8](repeating: 0, count: 1024)
        var bytes = Data()
        while true {
            let now = DispatchTime.now()
            guard now < deadline else { return nil }
            let remaining = Int32((deadline.uptimeNanoseconds - now.uptimeNanoseconds) / 1_000_000)
            guard poll(&descriptor, 1, remaining) > 0, descriptor.revents & Int16(POLLIN | POLLHUP) != 0 else {
                return nil
            }
            let count = Darwin.read(descriptor.fd, &buffer, buffer.count)
            guard count >= 0, bytes.count + count <= limit else { return nil }
            if count == 0 { break }
            bytes.append(contentsOf: buffer.prefix(count))
        }
        guard finished.wait(timeout: deadline) == .success, task.terminationReason == .exit,
              task.terminationStatus == 0 else { return nil }
        return bytes
    }

    private static func text(_ raw: Any?) -> String? {
        guard let value = raw as? String, value.utf8.count <= 128, !value.unicodeScalars.contains(where: {
            "/\\:".unicodeScalars.contains($0) || [.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory)
        }) else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespaces)
        guard trimmed.rangeOfCharacter(from: .alphanumerics) != nil,
              !["unknown", "not available", "unavailable", "none", "null", "(null)", "未知", "不可用", "無法使用"].contains(trimmed.lowercased()) else { return nil }
        return trimmed
    }

    private static func profile(_ data: Data) -> [String: String] {
        guard let report = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [:] }
        func section(_ key: String) -> [String: Any] {
            guard let rows = report[key] as? [[String: Any]], rows.count == 1 else { return [:] }
            return rows[0]
        }
        let hardware = section("SPHardwareDataType")
        let software = section("SPSoftwareDataType")
        let controller = section("SPiBridgeDataType")
        var fields = [String: String]()
        fields["model"] = text(hardware["machine_name"])
        fields["modelIdentifier"] = text(hardware["machine_model"]) ?? text(controller["ibridge_model_identifier_top"])
        fields["chip"] = text(hardware["chip_type"])
        fields["memory"] = text(hardware["physical_memory"])
        fields["bootVolume"] = text(software["boot_volume"])
        fields["osVersion"] = text(software["os_version"])
        fields["firmware"] = text(controller["ibridge_build"])
        if let serial = text(hardware["serial_number"]), serial.wholeMatch(of: #/[A-Z0-9]{8,20}/#) != nil {
            fields["serial"] = serial
        }
        if let uuid = text(controller["ibridge_boot_uuid"]), UUID(uuidString: uuid) != nil {
            fields["bootUUID"] = uuid
        }
        let levels = ["Full Security", "Reduced Security", "Permissive Security", "Medium Security", "No Security",
                      "完整安全性", "降低安全性", "宽松安全性", "中等安全性", "无安全性", "較低安全性", "寬鬆安全性", "無安全性",
                      "完整保安", "較低保安", "寬鬆保安", "中等保安", "無保安"]
        if let level = text(controller["ibridge_secure_boot"]), levels.contains(level) {
            fields["secureBoot"] = level
        }
        let flags = ["Enabled", "Disabled", "Yes", "No", "Disallowed", "已启用", "已啟用", "已停用", "是", "否", "被禁止", "不允許"]
        for (field, key) in ["sip": "ibridge_sb_sip", "ssv": "ibridge_sb_ssv", "ctrr": "ibridge_sb_ctrr",
                             "bootArgs": "ibridge_sb_boot_args", "kernelExtensions": "ibridge_sb_other_kext",
                             "userMDM": "ibridge_sb_manual_mdm", "depMDM": "ibridge_sb_device_mdm"] {
            if let flag = text(controller[key]), flags.contains(flag) { fields[field] = flag }
        }
        return fields
    }

    private static func fileVault(_ data: Data) -> String? {
        guard let output = String(data: data, encoding: .utf8) else { return nil }
        let lines = output.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard let first = lines.first, let last = lines.last, lines.count <= 2 else { return nil }
        let state = ["FileVault is On.": "开启", "FileVault is Off.": "关闭"][first]
        if lines.count == 1, let state { return state }
        guard lines.count == 1 || state != nil,
              let progress = last.wholeMatch(of: #/(Encryption|Decryption) in progress(?:: (?:Pending|Percent completed = ([0-9]+(?:\.[0-9]+)?)%?))?/#) else { return nil }
        if let number = progress.2 {
            guard let percentage = Double(number), (0...100).contains(percentage) else { return nil }
        }
        return progress.1 == "Encryption" ? "正在加密" : "正在解密"
    }

    static func macAddress(for localIPv4: String) -> String? {
        guard (7...15).contains(localIPv4.utf8.count) else { return nil }
        let octets = localIPv4.split(separator: ".").compactMap { UInt8($0) }
        guard octets.count == 4, octets.map(String.init).joined(separator: ".") == localIPv4,
              octets[0] != 0, octets[0] != 127, octets[0] < 224 else { return nil }

        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let head else { return nil }
        defer { freeifaddrs(head) }
        let interfaces = sequence(first: head) { $0.pointee.ifa_next }
        let matches = interfaces.filter { entry in
            guard let address = entry.pointee.ifa_addr, address.pointee.sa_family == AF_INET,
                  Int(address.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size else { return false }
            let ipv4 = UnsafeRawPointer(address).loadUnaligned(as: sockaddr_in.self).sin_addr
            return withUnsafeBytes(of: ipv4) { $0.elementsEqual(octets) }
        }
        guard matches.count == 1, let name = matches[0].pointee.ifa_name,
              matches[0].pointee.ifa_flags & UInt32(IFF_UP | IFF_LOOPBACK) == UInt32(IFF_UP) else { return nil }
        let links = interfaces.filter { entry in
            guard let address = entry.pointee.ifa_addr, address.pointee.sa_family == AF_LINK,
                  let candidate = entry.pointee.ifa_name else { return false }
            return strcmp(name, candidate) == 0
        }
        guard links.count == 1, let address = links[0].pointee.ifa_addr,
              let headerSize = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_data),
              Int(address.pointee.sa_len) >= headerSize else { return nil }
        var header = sockaddr_dl()
        memcpy(&header, address, headerSize)
        let offset = headerSize + Int(header.sdl_nlen)
        guard header.sdl_alen == 6, offset + 6 <= Int(header.sdl_len) else { return nil }
        let bytes = UnsafeRawBufferPointer(start: UnsafeRawPointer(address).advanced(by: offset), count: 6)
        guard bytes[0] & 1 == 0, !bytes.allSatisfy({ $0 == 0 }), !bytes.elementsEqual([2, 0, 0, 0, 0, 0]) else { return nil }
        return bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
    }
}
