import CryptoKit
import Foundation

extension Data {
    var vaultHex: String { map { String(format: "%02x", $0) }.joined() }
    fileprivate var digest: Data { Data(SHA256.hash(data: self)) }
}

enum VaultIntent {
    case protect(VaultDirectory.Selection)
    case preview(VaultItem)
    case export([VaultItem], URL, [Data: String])
}

struct VaultInterruption {
    let message: String
    let needsAcknowledgement: Bool

    init(_ error: Error, cancellation: String?, permission: PhonePermission, completed: [String]) {
        var details = [String]()
        if let cancellation { details.append(cancellation) }
        if !(error is CancellationError) { details.append(error.localizedDescription) }
        if details.isEmpty { details.append("操作已取消。") }
        if !completed.isEmpty {
            details.append("已交付 \(completed.count) 项：\(completed.joined(separator: "、"))。")
            if permission == .exportFiles { details.append("已导出的副本不可撤回。") }
        }
        details.append("如有未完成项，须重新申请。")
        message = details.joined(separator: " ")
        needsAcknowledgement = error is VaultCleanupFailure || !completed.isEmpty
    }
}

private struct VaultEntry {
    let item: VaultItem
    let digest: Data
    let label: String
}

private struct VaultManifest {
    let bytes: Data
    let scope: Data

    init(_ permission: PhonePermission, nonce: Data, entries: [VaultEntry]) throws {
        let invalid = LabError("文件清单无效，请检查文件、文件名、目标和数量。")
        var bytes = Data("GAV1".utf8)
        switch permission {
        case .protectFile: bytes.append(1)
        case .previewFile: bytes.append(2)
        case .exportFiles: bytes.append(3)
        default: throw invalid
        }
        guard nonce.count == 32, nonce.contains(where: { $0 != 0 }),
              (1...VaultItem.batchLimit).contains(entries.count), entries.count == 1 || permission == .exportFiles,
              Set(entries.map(\.item.id)).count == entries.count,
              Set(entries.map { $0.label.lowercased() }).count == entries.count else { throw invalid }
        bytes.append(nonce)
        bytes.append(UInt8(entries.count))
        for entry in entries {
            let item = entry.item
            let label = Data(entry.label.utf8)
            guard item.id.count == 16, item.id.contains(where: { $0 != 0 }), (1...VaultItem.maxSize).contains(item.size),
                  entry.digest.count == 32, label.count <= 1023 else { throw invalid }
            bytes.append(item.id)
            bytes.append(contentsOf: [0, 0, 0, 1])
            withUnsafeBytes(of: UInt32(item.size).bigEndian) { bytes.append(contentsOf: $0) }
            bytes.append(entry.digest)
            withUnsafeBytes(of: UInt16(label.count).bigEndian) { bytes.append(contentsOf: $0) }
            bytes.append(label)
        }
        guard bytes.count <= 16_384 else { throw invalid }
        self.bytes = bytes
        scope = bytes.digest
    }

    func requestTag(_ index: Int) -> Data {
        (Data("GAV1/request".utf8) + scope + Data([UInt8(index)])).digest
    }

    func replyTag(_ index: Int, body: Data) -> Data {
        (Data("GAV1/reply".utf8) + scope + Data([UInt8(index)]) + body.digest).digest
    }
}

struct VaultTransfer {
    let permission: PhonePermission
    private let source: VaultDirectory
    private let selectedSource: VaultDirectory.Selection?
    private let destination: VaultDirectory?
    private let entries: [VaultEntry]
    fileprivate let manifest: VaultManifest
    var workspace: Data { manifest.scope }
    var approval: Data { manifest.bytes }

    init(root: URL, intent: VaultIntent, authorize: () throws -> Void) throws {
        try authorize()
        let library = try VaultDirectory.library(in: root)
        func existing(_ item: VaultItem, label: String) throws -> VaultEntry {
            try authorize()
            let bytes = try library.read(item.name)
            guard bytes.count == item.size + VaultItem.overhead else { throw PhoneError.order }
            return VaultEntry(item: item, digest: bytes.digest, label: label)
        }
        switch intent {
        case .protect(let selection):
            permission = .protectFile
            selectedSource = selection
            let directory = selection.directory
            source = directory
            destination = library
            let name = selection.name
            try authorize()
            var body = try directory.read(name, matching: selection)
            defer { body.resetBytes(in: body.indices) }
            let item = VaultItem(id: try PhoneProof.randomBytes().prefix(16), size: body.count)
            try library.requireNew(item.name)
            entries = [VaultEntry(item: item, digest: body.digest, label: name)]
        case .preview(let item):
            selectedSource = nil
            guard item.size <= VaultItem.previewLimit else { throw LabError("预览仅支持不超过 64 KiB 的 UTF-8 纯文本。") }
            permission = .previewFile
            source = library
            destination = nil
            entries = [try existing(item, label: "")]
        case .export(let selected, let url, let names):
            selectedSource = nil
            guard (1...VaultItem.batchLimit).contains(selected.count) else { throw PhoneError.order }
            permission = .exportFiles
            source = library
            let folder = try VaultDirectory(url)
            destination = folder
            entries = try selected.map { item in
                guard let name = names[item.id] else { throw PhoneError.order }
                return try existing(item, label: folder.exportPath(name, outside: root))
            }
        }
        manifest = try VaultManifest(permission, nonce: PhoneProof.randomBytes(), entries: entries)
    }

    func run(link: PhoneBlockLink, completed: inout [String], requireNewWork: () throws -> Void) throws -> String? {
        guard link.volume == workspace, link.permission == permission else { throw PhoneError.order }
        return try run(completed: &completed, authorize: {
            try requireNewWork()
            try link.check()
        }, publish: { commit in
            try requireNewWork()
            try link.publish(commit)
        }, exchange: link.objectExchange)
    }

    fileprivate func run(completed: inout [String], authorize: () throws -> Void,
                         publish: (() throws -> Void) throws -> Void, exchange: (Data, Int) throws -> Data) throws -> String? {
        func check() throws {
            try Task.checkCancellation()
            try authorize()
        }
        let protecting = permission == .protectFile
        for (index, entry) in entries.enumerated() {
            try check()
            let item = entry.item
            let output = protecting ? item.name : String(entry.label.split(separator: "/").last ?? "")
            try destination?.requireNew(output)
            var body = try source.read(protecting ? entry.label : item.name, matching: selectedSource)
            defer { body.resetBytes(in: body.indices) }
            guard body.count == item.size + (protecting ? 0 : VaultItem.overhead), body.digest == entry.digest else {
                throw LabError("文件内容已更改，原批准不再适用。")
            }
            let header = manifest.requestTag(index)
            var request = try PhoneMemory.buffer(count: header.count + body.count)
            request.withUnsafeMutableBytes { (bytes: UnsafeMutableRawBufferPointer) in
                header.withUnsafeBytes { bytes[..<header.count].copyBytes(from: $0) }
                body.withUnsafeBytes { bytes[header.count...].copyBytes(from: $0) }
            }
            defer { request.resetBytes(in: request.indices) }
            let expected = 32 + item.size + (protecting ? VaultItem.overhead : 0)
            try check()
            var reply = try exchange(request, expected)
            defer { reply.resetBytes(in: reply.indices) }
            guard reply.count == expected else { throw PhoneError.order }
            let tag = Data(reply.prefix(32))
            reply.removeFirst(32)
            guard tag == manifest.replyTag(index, body: reply) else { throw PhoneError.order }
            try check()
            if let destination {
                guard protecting || permission == .exportFiles else { throw PhoneError.order }
                try destination.create(output, data: reply, check: check, publish: publish) {
                    completed.append(item.shortID)
                }
            } else {
                guard permission == .previewFile, let text = String(data: reply, encoding: .utf8),
                      !text.unicodeScalars.contains(where: { $0.properties.generalCategory == .control && !"\t\r\n".unicodeScalars.contains($0) }) else {
                    throw LabError("仅可预览 UTF-8 纯文本。")
                }
                try check()
                return text
            }
        }
        try check()
        return nil
    }
}

enum VaultDiagnostics {
    static func run() throws {
        let item = VaultItem(id: Data(repeating: 2, count: 16), size: 3)
        let body = Data("abc".utf8)
        let entry = VaultEntry(item: item, digest: body.digest, label: "a.txt")
        let nonce = Data(repeating: 1, count: 32)
        let value = try VaultManifest(.protectFile, nonce: nonce, entries: [entry])
        guard value.scope.vaultHex == "8e27942ddc45b7653817bca4d0929578ac77fb344a89dc224d71e838f42847a5",
              value.requestTag(0).vaultHex == "2407eb7dfd03a21673c003c3d7d0ddcc6722d3fceeb5c1576224e2b8c2dd0338",
              value.replyTag(0, body: body).vaultHex == "f5701ee77d629fed55a6db3f3a3b84f314fdced5e3a2da1ac30bbf40cc00d2ea",
              value.requestTag(0) != value.requestTag(1),
              (try? VaultManifest(.exportFiles, nonce: nonce, entries: [entry, entry])) == nil,
              (try? VaultManifest(.protectFile, nonce: Data(), entries: [entry])) == nil,
              ["..", ".", "a/b", "x\u{202e}txt", "a\nb"].allSatisfy({ !VaultDirectory.validName($0) }) else {
            throw LabError("保护库清单或数据帧自检失败。")
        }
        try checkFiles()
        print("保护库自检通过：清单与帧向量、匿名暂存、中断清理、独占发布、拒绝覆盖与链接、目录替换。")
        print("模拟通道通过：预览不发布、批量失败、取消、撤权、目标抢占、清理告警与已交付清单。未验证真机授权、强杀或介质擦除。")
    }

    private static func checkFiles() throws {
        let manager = FileManager.default
        let failure = LabError("保护库文件自检失败。")
        guard let base = realpath(manager.temporaryDirectory.path, nil) else { throw failure }
        defer { free(base) }
        let root = URL(fileURLWithPath: String(cString: base), isDirectory: true)
            .appending(path: "VaultCheck-" + UUID().uuidString, directoryHint: .isDirectory)
        guard mkdir(root.path, 0o700) == 0 else { throw failure }
        defer { try? manager.removeItem(at: root) }
        let store = root.appending(path: "Store", directoryHint: .isDirectory)
        guard mkdir(store.path, 0o700) == 0 else { throw failure }
        let folder = try VaultDirectory.library(in: store)
        let source = root.appending(path: "selection.bin")
        try Data([1]).write(to: source)
        let selection = try VaultDirectory.Selection(source)
        var importChecks = 0
        do {
            _ = try VaultTransfer(root: store, intent: .protect(selection)) {
                importChecks += 1
                if importChecks == 2 { throw PhoneError.continuation }
            }
            throw failure
        } catch PhoneError.continuation {
            guard importChecks == 2 else { throw failure }
        }
        print("通过：导入读取前再次验证，授权失效时不读取源文件。")
        _ = try VaultTransfer(root: store, intent: .protect(selection), authorize: {})
        try Data([1]).write(to: source, options: .atomic)
        guard (try? VaultTransfer(root: store, intent: .protect(selection), authorize: {})) == nil else { throw failure }
        print("通过：等待验证时原路径被同内容文件替换，拒绝读取。")
        let name = String(repeating: "ab", count: 16)
        let bytes = Data(repeating: 123, count: 100_000)
        func create(_ name: String, data: Data = bytes, check: () throws -> Void = {}) throws {
            try folder.create(name, data: data, check: check, publish: { try check(); try $0() }, published: {})
        }
        try create(name)
        guard try folder.read(name) == bytes, try folder.list().map(\.name) == [name],
              (try? create(name)) == nil,
              symlink(name, folder.path + "/link") == 0,
              (try? folder.read("link")) == nil, (try? create("link")) == nil,
              symlink(folder.path, root.path + "/alias") == 0,
              (try? VaultDirectory(root.appending(path: "alias", directoryHint: .isDirectory))) == nil else { throw failure }
        var checks = 0
        do {
            try create("partial") {
                guard try Set(manager.contentsOfDirectory(atPath: folder.path)) == [name, "link"] else { throw failure }
                checks += 1
                if checks == 3 { throw CancellationError() }
            }
            throw failure
        } catch is CancellationError {}
        try folder.requireNew("partial")
        try create(String(repeating: "cd", count: 16))
        try create(String(repeating: "ef", count: 16), data: Data(repeating: 1, count: VaultItem.overhead + 3))
        try checkTransfers(store: store, items: folder.list())
        let moved = root.path + "/replaced"
        let before = try Set(manager.contentsOfDirectory(atPath: folder.path))
        checks = 0
        let changed: Void? = try? create("changed") {
            checks += 1
            if checks == 3 {
                guard rename(folder.path, moved) == 0, mkdir(folder.path, 0o700) == 0 else { throw failure }
            }
        }
        guard changed == nil, try Set(manager.contentsOfDirectory(atPath: moved)) == before,
              try manager.contentsOfDirectory(atPath: folder.path).isEmpty,
              (try? folder.read(name)) == nil, (try? create("changed")) == nil else { throw failure }
    }

    private static func checkTransfers(store: URL, items: [VaultItem]) throws {
        enum Scenario: CaseIterable { case denied, invalidReply, cancelled, revoked, collision, cleanup, success }
        let failure = LabError("保护库模拟交付自检失败。")
        guard items.count == 3 else { throw failure }
        let preview = try VaultTransfer(root: store, intent: .preview(items[2]), authorize: {})
        var receipt: [String] = []
        let text = try preview.run(completed: &receipt, authorize: {}, publish: { _ in throw failure }) { _, _ in
            let body = Data("abc".utf8)
            return preview.manifest.replyTag(0, body: body) + body
        }
        guard text == "abc", receipt.isEmpty else { throw failure }
        let warning = VaultInterruption(VaultCleanupFailure(cause: failure), cancellation: "已取消",
                                        permission: .exportFiles, completed: [])
        guard warning.needsAcknowledgement, warning.message.contains("已取消"), warning.message.contains("警告"),
              warning.message.contains(failure.message) else { throw failure }

        let names = ["first", "second", "third"]
        let targets = Dictionary(uniqueKeysWithValues: zip(items.map(\.id), names))
        let sentinel = Data([42])
        for scenario in Scenario.allCases {
            let url = store.deletingLastPathComponent().appending(path: UUID().uuidString, directoryHint: .isDirectory)
            guard mkdir(url.path, 0o700) == 0 else { throw failure }
            let folder = try VaultDirectory(url)
            let transfer = try VaultTransfer(root: store, intent: .export(items, url, targets), authorize: {})
            var requested = 0, attempts = 0
            var completed: [String] = []
            let result = Result {
                try transfer.run(completed: &completed, authorize: {
                    if scenario == .denied { throw PhoneError.order }
                    if attempts == 2, scenario == .cleanup { throw VaultCleanupFailure(cause: CancellationError()) }
                }, publish: { commit in
                    attempts += 1
                    if attempts == 2 {
                        switch scenario {
                        case .cancelled: throw CancellationError()
                        case .revoked: throw PhoneError.order
                        case .collision: try sentinel.write(to: url.appending(path: names[1]), options: .withoutOverwriting)
                        default: break
                        }
                    }
                    try commit()
                }, exchange: { request, expected in
                    let index = requested
                    guard index < items.count, request.starts(with: transfer.manifest.requestTag(index)),
                          expected == 32 + items[index].size else { throw failure }
                    requested += 1
                    if index == 1, scenario == .invalidReply { return Data(count: expected) }
                    let body = Data(repeating: UInt8(index + 1), count: items[index].size)
                    return transfer.manifest.replyTag(index, body: body) + body
                })
            }
            let expected: (requests: Int, attempts: Int, published: Int)
            switch scenario {
            case .denied: expected = (0, 0, 0)
            case .invalidReply: expected = (2, 1, 1)
            case .cancelled, .revoked, .collision: expected = (2, 2, 1)
            case .cleanup: expected = (2, 2, 2)
            case .success: expected = (3, 3, 3)
            }
            var files = Set(names.prefix(expected.published))
            if scenario == .collision { files.insert(names[1]) }
            guard requested == expected.requests, attempts == expected.attempts,
                  completed == items.prefix(expected.published).map(\.shortID),
                  try Set(FileManager.default.contentsOfDirectory(atPath: url.path)) == files else { throw failure }
            for index in 0..<expected.published {
                guard try folder.read(names[index]) == Data(repeating: UInt8(index + 1), count: items[index].size) else { throw failure }
            }
            switch result {
            case .success: guard scenario == .success else { throw failure }
            case .failure(let error):
                guard scenario != .success, (error is CancellationError) == (scenario == .cancelled),
                      (error is VaultCleanupFailure) == (scenario == .cleanup) else { throw failure }
                if scenario == .collision { guard try folder.read(names[1]) == sentinel else { throw failure } }
                let report = VaultInterruption(error, cancellation: "已取消", permission: .exportFiles, completed: completed)
                guard report.message.contains("已取消"), completed.allSatisfy(report.message.contains),
                      report.needsAcknowledgement == (expected.published > 0),
                      scenario != .cleanup || report.message.contains("警告") else { throw failure }
            }
        }
    }
}
