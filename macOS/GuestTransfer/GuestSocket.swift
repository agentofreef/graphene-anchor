import Darwin
import Foundation

enum GuestSocket {
    enum Failure: String, LocalizedError {
        case connection = "无法连接宿主 Mac，请检查工作区是否仍在运行。"
        case timeout = "连接宿主 Mac 超时，请稍后重试。"
        var errorDescription: String? { rawValue }
    }

    static func withHost<T>(port: UInt32, check: () throws -> Void, body: (Int32) throws -> T) throws -> T {
        let fd = Darwin.socket(AF_VSOCK, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure.connection }
        defer { Darwin.close(fd) }

        let flags = fcntl(fd, F_GETFL)
        var enabled: Int32 = 1
        guard flags >= 0,
              fcntl(fd, F_SETFD, FD_CLOEXEC) == 0,
              fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0,
              setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0
        else { throw Failure.connection }

        // sys/vsock.h specifies host byte order for both fields. The packed
        // sockaddr_vm is shorter than sockaddr, so provide aligned storage.
        var address = sockaddr_vm()
        address.svm_len = UInt8(MemoryLayout<sockaddr_vm>.size)
        address.svm_family = sa_family_t(AF_VSOCK)
        address.svm_port = port
        address.svm_cid = UInt32(VMADDR_CID_HOST)
        var storage = sockaddr_storage()
        withUnsafeMutableBytes(of: &storage) { $0.storeBytes(of: address, as: sockaddr_vm.self) }
        let result = withUnsafePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(address.svm_len))
            }
        }
        if result != 0 {
            guard errno == EINPROGRESS else { throw Failure.connection }
            try waitForConnection(fd, check: check)
        }
        try check()
        guard fcntl(fd, F_SETFL, flags) == 0 else { throw Failure.connection }
        return try body(fd)
    }

    private static func waitForConnection(_ fd: Int32, check: () throws -> Void) throws {
        let deadline = ContinuousClock.now + .seconds(15)
        var event = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        while ContinuousClock.now < deadline {
            try check()
            let result = poll(&event, 1, 100)
            if result == 0 || (result < 0 && errno == EINTR) { continue }
            var error: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            guard result == 1, event.revents & Int16(POLLOUT) != 0,
                  event.revents & Int16(POLLERR | POLLHUP | POLLNVAL) == 0,
                  getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0, error == 0
            else { throw Failure.connection }
            return
        }
        throw Failure.timeout
    }
}
