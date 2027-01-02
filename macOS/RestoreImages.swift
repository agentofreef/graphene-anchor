import Foundation
import Virtualization

enum ImageChoice: Equatable {
    case automatic
    case local(URL, String)
    case download
}

@MainActor
enum RestoreImages {
    private static let lastPathKey = "lastSuccessfulRestoreImagePath"
    private static let cache = URL.cachesDirectory.appending(path: "GrapheneAnchorLab", directoryHint: .isDirectory)

    static func remember(_ source: URL) {
        guard (try? MachineStore.requireFile(source)) != nil else { return }
        UserDefaults.standard.set(source.path, forKey: lastPathKey)
    }

    static func findLocal() async throws -> ImageChoice {
        try Task.checkCancellation()
        let lastPath = UserDefaults.standard.string(forKey: lastPathKey)
        if let lastPath, lastPath.hasPrefix("/") {
            let source = URL(filePath: lastPath, directoryHint: .notDirectory)
            if let local = try? await validate(source) { return local }
        }
        for folder in [cache, URL.downloadsDirectory] {
            try Task.checkCancellation()
            let files = await candidates(in: folder, isCache: folder == cache)
            for source in files where source.path != lastPath {
                try Task.checkCancellation()
                if let local = try? await validate(source) { return local }
            }
        }
        try Task.checkCancellation()
        return .download
    }

    private nonisolated static func accessible(_ folder: URL, isCache: Bool) -> Bool {
        let descriptor = open(folder.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else { return false }
        defer { close(descriptor) }
        var attributes = stat()
        guard fstat(descriptor, &attributes) == 0, attributes.st_flags & UInt32(SF_DATALESS) == 0,
              (try? folder.resourceValues(forKeys: [.volumeIsLocalKey]).volumeIsLocal) == true else { return false }
        return !isCache || (attributes.st_uid == geteuid() && attributes.st_mode & 0o077 == 0)
    }

    private nonisolated static func candidates(in folder: URL, isCache: Bool) async -> [URL] {
        guard accessible(folder, isCache: isCache),
              let entries = try? FileManager.default.contentsOfDirectory(at: folder,
                  includingPropertiesForKeys: [.contentModificationDateKey], options: .skipsHiddenFiles) else { return [] }
        var images: [(source: URL, modified: Date)] = []
        for entry in entries where entry.pathExtension.lowercased() == "ipsw" {
            let modified = try? entry.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate
            images.append((entry, modified ?? .distantPast))
        }
        return images.sorted { $0.modified > $1.modified }.map(\.source)
    }

    private nonisolated static func validate(_ source: URL) async throws -> ImageChoice {
        try Task.checkCancellation()
        let attributes = try MachineStore.requireFile(source)
        guard attributes.st_flags & UInt32(SF_DATALESS) == 0, FileManager.default.isReadableFile(atPath: source.path),
              try source.resourceValues(forKeys: [.volumeIsLocalKey]).volumeIsLocal == true else {
            throw LabError("恢复镜像必须已完整保存在本机。")
        }
        let image = try await VZMacOSRestoreImage.image(from: source)
        guard let requirements = image.mostFeaturefulSupportedConfiguration,
              requirements.minimumSupportedCPUCount <= MachineStore.guestCPUCount,
              requirements.minimumSupportedMemorySize <= MachineStore.guestMemorySize else {
            throw LabError("这份 macOS 恢复镜像不支持本机的 \(MachineStore.guestCPUCount) 核、\(MachineStore.guestMemoryGiB) GiB 工作区配置。")
        }
        try Task.checkCancellation()
        let version = image.operatingSystemVersion
        let patch = version.patchVersion == 0 ? "" : ".\(version.patchVersion)"
        return .local(source, "macOS \(version.majorVersion).\(version.minorVersion)\(patch) · 本机镜像")
    }

    private static func latestURL() async throws -> URL {
        let (stream, continuation) = AsyncThrowingStream<URL, Error>.makeStream()
        let lookup = Task {
            do {
                let image = try await VZMacOSRestoreImage.latestSupported
                continuation.yield(image.url)
                continuation.finish()
            } catch {
                continuation.finish(throwing: error)
            }
        }
        defer { lookup.cancel() }
        var results = stream.makeAsyncIterator()
        guard let url = try await results.next() else { throw CancellationError() }
        return url
    }

    static func download(progress: @escaping @MainActor (Double?) -> Void) async throws -> URL {
        try Task.checkCancellation()
        progress(nil)
        guard (mkdir(cache.path, 0o700) == 0 || errno == EEXIST), accessible(cache, isCache: true) else {
            throw LabError("无法使用私有恢复镜像缓存目录。")
        }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCredentialStorage = nil
        configuration.httpCookieStorage = nil
        let session = URLSession(configuration: configuration)
        let delegate = DownloadProgress()
        delegate.report = progress
        defer {
            delegate.report = nil
            session.invalidateAndCancel()
        }
        do {
            let url = try await latestURL()
            try Task.checkCancellation()
            guard url.scheme?.lowercased() == "https" else { throw LabError("恢复镜像下载地址无效。") }
            let (temporary, response) = try await session.download(from: url, delegate: delegate)
            let source = try await publish(temporary, response: response, in: cache)
            progress(1)
            return source
        } catch {
            try Task.checkCancellation()
            throw error
        }
    }

    private nonisolated static func publish(_ temporary: URL, response: URLResponse, in folder: URL) async throws -> URL {
        var owned: URL? = temporary
        defer { if let owned { unlink(owned.path) } }
        try Task.checkCancellation()
        guard (response as? HTTPURLResponse)?.statusCode == 200, response.url?.scheme?.lowercased() == "https" else {
            throw LabError("未能从 Apple 下载完整的 macOS 恢复镜像。")
        }
        guard accessible(folder, isCache: true) else { throw LabError("无法使用私有恢复镜像缓存目录。") }
        let identifier = UUID().uuidString
        let staging = folder.appending(path: ".\(identifier).ipsw")
        let destination = folder.appending(path: "macOS-\(identifier).ipsw")
        try FileManager.default.moveItem(at: temporary, to: staging)
        owned = staging
        _ = try await validate(staging)
        guard renamex_np(staging.path, destination.path, UInt32(RENAME_EXCL | RENAME_NOFOLLOW_ANY)) == 0 else {
            throw LabError("无法保存恢复镜像，不会覆盖已有文件。")
        }
        owned = nil
        return destination
    }
}

@MainActor
private final class DownloadProgress: NSObject, URLSessionTaskDelegate {
    var report: (@MainActor (Double?) -> Void)?
    private var observation: NSKeyValueObservation?
    private var lastPercent = -1

    nonisolated func urlSession(_ session: URLSession, didCreateTask task: URLSessionTask) {
        Task { @MainActor [weak self] in
            self?.observe(task.progress)
        }
    }

    private func observe(_ progress: Progress) {
        observation = progress.observe(\.fractionCompleted, options: [.initial, .new]) { [weak self] current, _ in
            let fraction = current.fractionCompleted
            guard fraction.isFinite, fraction > 0 else { return }
            let percent = Int(min(0.99, fraction) * 100)
            Task { @MainActor [weak self] in
                guard let self, percent > lastPercent else { return }
                lastPercent = percent
                report?(min(0.99, fraction))
            }
        }
    }
}
