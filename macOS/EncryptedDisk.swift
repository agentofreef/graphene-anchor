import Foundation

final class EncryptedDisk {
    static let fileName = "Storage.sparseimage"
    static let capacity: Int64 = 64 * 1024 * 1024 * 1024

    let volume: URL
    private let image: URL
    private let lifetime = Pipe()
    private let watcher = Process()

    private static func validatePassword(_ password: String) throws {
        let normalized = password.precomposedStringWithCanonicalMapping
        guard normalized.trimmingCharacters(in: .whitespacesAndNewlines).count >= 12,
              normalized.utf8.count <= 255, normalized.rangeOfCharacter(from: .controlCharacters) == nil else {
            throw LabError("加密密码至少需要 12 个字符（不计首尾空白），最多 255 个 UTF-8 字节，不能包含控制字符。")
        }
    }

    private static func run(_ arguments: [String], password: String? = nil, failure: String) throws -> Data {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
        task.arguments = arguments
        task.standardError = FileHandle.nullDevice
        let output = arguments.contains("-plist") ? Pipe() : nil
        if let output { task.standardOutput = output }
        else { task.standardOutput = FileHandle.nullDevice }
        if let password {
            try validatePassword(password)
            let input = Pipe()
            var bytes = Data(password.precomposedStringWithCanonicalMapping.utf8)
            bytes.append(0)
            defer { bytes.resetBytes(in: bytes.indices) }
            try input.fileHandleForWriting.write(contentsOf: bytes)
            try input.fileHandleForWriting.close()
            task.standardInput = input.fileHandleForReading
        } else {
            task.standardInput = FileHandle.nullDevice
        }
        try task.run()
        let timeout = DispatchWorkItem {
            guard task.isRunning else { return }
            task.terminate()
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) {
                if task.isRunning { kill(task.processIdentifier, SIGKILL) }
            }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + (output == nil ? 60 : 5), execute: timeout)
        defer { timeout.cancel() }
        let data = try output?.fileHandleForReading.readToEnd()
        task.waitUntilExit()
        guard task.terminationStatus == 0 else { throw LabError(failure) }
        return data ?? Data()
    }

    private static func properties(_ command: [String]) throws -> [String: Any] {
        let failure = "无法确认磁盘加密或挂载状态，已阻止操作。"
        let data = try run(command, failure: failure)
        guard let result = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw LabError(failure)
        }
        return result
    }

    static func verifyImage(_ image: URL) throws {
        try MachineStore.requireFile(image)
        let info = try properties(["isencrypted", "-plist", image.path])
        guard info["encrypted"] as? Bool == true, info["passphrase-count"] as? Int == 1,
              info["private-key-count"] as? Int == 0 else {
            throw LabError("系统盘不是预期的加密镜像，已阻止操作。")
        }
    }

    private static func attachments(of image: URL) throws -> [[String: Any]] {
        guard let images = try properties(["info", "-plist"])["images"] as? [[String: Any]] else {
            throw LabError("无法确认磁盘是否已卸载。")
        }
        return images.filter { $0["image-path"] as? String == image.path }
    }

    static func requireClosed(_ image: URL) throws {
        guard try attachments(of: image).isEmpty else {
            throw LabError("加密镜像仍处于打开状态。请先在「磁盘工具」中推出对应的 AnchorLab 磁盘。")
        }
    }

    static func verifyMount(in folder: URL, volume: URL) throws {
        let image = folder.appending(path: fileName)
        try MachineStore.requireFile(image)
        let attached = try attachments(of: image)
        guard let resolved = realpath(volume.path, nil) else { throw LabError("加密磁盘已断开。") }
        defer { free(resolved) }
        guard attached.count == 1, let info = attached.first, info["image-encrypted"] as? Bool == true,
              let entities = info["system-entities"] as? [[String: Any]],
              entities.compactMap({ $0["mount-point"] as? String }) == [volume.path],
              String(cString: resolved) == volume.path else {
            throw LabError("无法验证加密磁盘的独立挂载点。")
        }
    }

    private init(in folder: URL) throws {
        image = folder.appending(path: Self.fileName)
        try Self.verifyImage(image)
        try Self.requireClosed(image)
        guard let temporary = realpath(FileManager.default.temporaryDirectory.path, nil) else {
            throw LabError("无法定位私有挂载目录。")
        }
        defer { free(temporary) }
        let parent = URL(fileURLWithPath: String(cString: temporary), isDirectory: true)
            .appending(path: "AnchorDisk-\(UUID())", directoryHint: .isDirectory)
        volume = parent.appending(path: "Private", directoryHint: .isDirectory)
        guard mkdir(parent.path, 0o700) == 0 else { throw LabError("无法创建私有挂载目录。") }
        do {
            try startWatcher(parent: parent)
        } catch {
            rmdir(parent.path)
            throw error
        }
    }

    private func unlock(password: String) throws {
        _ = try Self.run(["attach", "-stdinpass", "-noautoopen", "-nobrowse", "-mountpoint", volume.path,
                          "-quiet", image.path], password: password, failure: "无法解锁加密系统盘。请检查密码、磁盘状态和可用空间。")
        try Self.verifyMount(in: image.deletingLastPathComponent(), volume: volume)
        guard watcher.isRunning else { throw LabError("磁盘清理进程已停止。") }
    }

    private func startWatcher(parent: URL) throws {
        watcher.executableURL = URL(fileURLWithPath: "/bin/sh")
        watcher.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        watcher.arguments = ["-c", """
            read -r finished && exit 0
            for delay in 1 1 2 3 5; do
                [ -d "$1" ] && /usr/bin/hdiutil detach -quiet "$1" && break
                /bin/sleep "$delay"
            done
            /bin/rmdir "$2"
            """, "AnchorDiskCleanup", volume.path, parent.path]
        watcher.standardInput = lifetime
        watcher.standardOutput = FileHandle.nullDevice
        watcher.standardError = FileHandle.nullDevice
        try watcher.run()
    }

    func close() throws {
        if FileManager.default.fileExists(atPath: volume.path) {
            let failure = "加密盘未能卸载，仍可能被访问。请关闭占用它的程序并重试。"
            for attempt in 1...4 {
                do {
                    _ = try Self.run(["detach", "-quiet", volume.path], failure: failure)
                    break
                } catch {
                    if attempt == 4 { throw error }
                    Thread.sleep(forTimeInterval: 0.25)
                }
            }
        }
        try Self.requireClosed(image)
        if watcher.isRunning { watcher.terminate() }
        try? lifetime.fileHandleForWriting.close()
        rmdir(volume.deletingLastPathComponent().path)
    }

    deinit { try? lifetime.fileHandleForWriting.close() }

    static func createProbe(in folder: URL) throws -> EncryptedDisk {
        guard folder.lastPathComponent.hasPrefix("Probe-"),
              UUID(uuidString: String(folder.lastPathComponent.dropFirst(6))) != nil,
              try FileManager.default.contentsOfDirectory(atPath: folder.path).isEmpty else {
            throw LabError("仅可为独立测量创建临时磁盘。")
        }
        let password = UUID().uuidString + UUID().uuidString
        let image = folder.appending(path: fileName)
        _ = try run(["create", "-type", "SPARSE", "-size", "68g", "-fs", "APFS", "-volname", "AnchorLab",
                     "-encryption", "AES-256", "-stdinpass", "-quiet", image.path], password: password,
                    failure: "无法创建 AES-256 加密系统盘。请检查可用空间。")
        let disk = try EncryptedDisk(in: folder)
        do {
            try disk.unlock(password: password)
            return disk
        } catch {
            try disk.close()
            throw error
        }
    }
}
