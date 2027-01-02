import CryptoKit
import Darwin
import Foundation

// No device, XPC, or user identity. The in-process service uses production
// SessionDisk for every read, write and commit, including the reserved page.
struct LabError: Error { init(_ message: String) {} }
enum PhoneError: Error { case order }
enum MachineStore {
    static let guestCPUCount = 8
    static let guestMemorySize: UInt64 = 16 << 30
    static let guestSnapshotCapacity: UInt64 = 20 << 30
}
enum PhoneDiskFormat: String {
    case ga05 = "GA05", ga02, ga04
    var fileName: String { PhoneStorage.sessionFileName }
    var fileSize: Int64 { PhoneStorage.sessionFileSize }
}
enum Grant {
    case create, openSession
    var isCreatingDisk: Bool { self == .create }
    var isOpeningDisk: Bool { self == .openSession }
    var isSessionDisk: Bool { true }
    var isLocalDisk: Bool { true }
}

final class PhoneBlockLink: BlockDelivery, SessionKeySource {
    let volume = Data(1...32)
    let phoneFingerprint = Data(33...64)
    let permission: Grant
    let key: SymmetricKey
    var live = true
    var disk: SessionDisk!
    init(_ permission: Grant, _ key: SymmetricKey) { self.permission = permission; self.key = key }
    func attach(_ fd: Int32) throws {
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        disk = try SessionDisk(volume: volume, file: file, creating: permission.isCreatingDisk, source: self)
    }
    func check() throws { if !live { throw PhoneError.order } }
    func close() { live = false }
    func withKey(_ use: (SymmetricKey) throws -> Void) throws { try check(); try use(key) }
    func deliver(_ operation: () -> Int) throws -> Int { try check(); return operation() }
    func localDisk<T>(_ body: (PhoneBlockLink) throws -> T) throws -> T { try check(); return try body(self) }
    func commit(finalize: Bool) throws { if finalize { try disk.finalize() } else { try disk.commit() } }
    func transfer(offset: UInt64, length: Int, patch: Data?) throws -> Data {
        try disk.transfer(offset: offset, length: length, patch: patch)
    }
    func exchange(operation: UInt8, offset: UInt64, length: Int, pages: Int, replyBytes: Int,
                  input: (Data) throws -> Data) throws -> (slots: Data, output: Data) { fatalError() }
}

@main private enum SnapshotVolumeTests {
    static func main() throws {
        try PhoneMemory.prepare()
        let folder = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        let master = SymmetricKey(size: .bits256)
        let sample = Data(repeating: 33, count: 4096)
        let context: Data
        let publicKey: Curve25519.KeyAgreement.PublicKey
        do {
            let link = PhoneBlockLink(.create, master)
            let storage = try PhoneStorage(folder: folder, link: link, creating: true)
            guard (try? storage.shutdownStamp()) == nil else { throw PhoneError.order }
            try storage.write(offset: 0, data: sample)
            try storage.flush()
            try storage.finalizeInstallation()
        }
        do {
            let link = PhoneBlockLink(.openSession, master)
            let storage = try PhoneStorage(folder: folder, link: link, creating: false)
            guard (try? storage.shutdownStamp()) == nil else { throw PhoneError.order }
            storage.beginRuntime()
            publicKey = try PhoneSnapshotKey.provision(in: storage, check: link.check)
            try storage.write(offset: 4096, data: sample)
            link.close()
            guard (try? storage.shutdownStamp()) == nil else { throw PhoneError.order }
            try storage.checkpoint()
            context = try storage.checkpointContext()
            guard try context == storage.checkpointContext(memorySize: 16 << 30, cores: 8),
                  try context != storage.checkpointContext(memorySize: 8 << 30, cores: 8),
                  try context != storage.checkpointContext(memorySize: 16 << 30, cores: 6) else { throw PhoneError.order }
            guard (try? storage.delivery()) == nil else { throw PhoneError.order }
        }
        // Rejected resume, followed by a fresh connection to the same volume.
        for cancelled in [true, false] {
            let link = PhoneBlockLink(.openSession, master)
            let storage = try PhoneStorage(folder: folder, link: link, creating: false)
            storage.beginRuntime()
            _ = try PhoneSnapshotKey.withRecipient(in: storage, check: link.check) { key in
                guard key.publicKey.rawRepresentation == publicKey.rawRepresentation else { throw PhoneError.order }
            }
            try storage.pinReopenedCheckpoint()
            guard (try? storage.shutdownStamp()) == nil else { throw PhoneError.order }
            guard try context == storage.checkpointContext() else { throw PhoneError.order }
            try storage.requireRestorable(resumingUntil: .now + .seconds(4))
            let finished = DispatchSemaphore(value: 0)
            DispatchQueue.global().async {
                let admitted = (try? storage.delivery()) != nil
                precondition(admitted != cancelled)
                finished.signal()
            }
            guard finished.wait(timeout: .now() + 1.1) == .timedOut else { throw PhoneError.order }
            if cancelled {
                storage.cancelRestore()
            } else {
                try storage.completeRestore { precondition(finished.wait(timeout: .now()) == .timedOut) }
            }
            guard finished.wait(timeout: .now() + 1) == .success else { throw PhoneError.order }
            if !cancelled {
                let stamp = try storage.shutdownStamp()
                var actual = stat()
                guard stat(folder.appending(path: PhoneStorage.sessionFileName).path, &actual) == 0,
                      stamp.st_ino == actual.st_ino && stamp.st_dev == actual.st_dev else { throw PhoneError.order }
                guard try storage.read(offset: 0, length: sample.count * 2) == sample + sample else { throw PhoneError.order }
            } else {
                guard (try? storage.shutdownStamp()) == nil else { throw PhoneError.order }
            }
        }
        print("GA05 encrypted snapshot key page, forced loss, reopen, cancellation and I/O barrier passed.")
    }
}
