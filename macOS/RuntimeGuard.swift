import Darwin
import Foundation
import OSLog

final class RuntimeGuard {
    private static let log = Logger(subsystem: "local.grapheneanchor.GrapheneAnchorLab", category: "isolation")

    static func unconfirmedStop() -> Never {
        log.fault("未确认隔离，紧急结束持有进程；不是暂停成功。")
        _exit(71)
    }

    private static let second: UInt64 = 1_000_000_000
    private static let detection = 2 * second
    private static let cutoff = 5 * second
    private static let helper = "--runtime-guard"
    private static let fixture = "--runtime-guard-check"
    private static let unavailable = LabError("无法建立独立冻结守护，拒绝运行虚拟机。")
    private static let lost: Int32 = 70
    private static let release: UInt64 = 0
    private static let ready: UInt64 = 1
    private static let isolatedStop: UInt64 = 2
    private static let stopLimit = 10 * second
    private static let descriptor: Int32 = 3

    private static var now: UInt64 { clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) }

    private let monitor = DispatchQueue(label: "lab.guard", qos: .userInteractive)
    private let timer: DispatchSourceTimer
    private let gate: DispatchQueue
    private let valid: () -> Bool
    private let revoke: () -> Void
    private let child: Child
    private var renewed: UInt64
    private var sample: UInt64
    private var pending = false
    private var invalid = false
    private var stopping = false
    private var finished = false

    convenience init(phone: RuntimeAuthorization) throws {
        try self.init(queue: phone.queue, valid: { phone.isValid }, revoke: { phone.revoke() })
    }

    private init(queue: DispatchQueue, valid: @escaping () -> Bool, revoke: @escaping () -> Void) throws {
        dispatchPrecondition(condition: .onQueue(queue))
        guard valid() else { throw Self.unavailable }
        let worker = try Child(command: Self.helper)
        guard Self.receive(worker.socket, until: Self.now + Self.second) == Self.ready else {
            worker.abandon()
            throw Self.unavailable
        }
        let start = Self.now
        guard start > Self.ready, valid(), Self.now < start + Self.second,
              Self.send(start, to: worker.socket) else {
            worker.abandon()
            throw Self.unavailable
        }
        guard Self.receive(worker.socket, until: start + Self.second) == start else {
            worker.finish()
            throw Self.unavailable
        }
        child = worker
        gate = queue
        self.valid = valid
        self.revoke = revoke
        renewed = start
        sample = start
        timer = DispatchSource.makeTimerSource(flags: .strict, queue: monitor)
        timer.schedule(deadline: .now(), repeating: .milliseconds(200))
        timer.setEventHandler { [weak self] in self?.tick() }
        timer.activate()
        guard isActive else {
            finish()
            throw Self.unavailable
        }
    }

    var isActive: Bool {
        dispatchPrecondition(condition: .onQueue(gate))
        let authorized = valid()
        return monitor.sync {
            guard !invalid else { return false }
            guard authorized, Self.now < renewed + Self.detection else {
                expire()
                return false
            }
            exchange(renewed)
            if Self.now >= renewed + Self.detection { expire() }
            return !invalid
        }
    }

    func invalidate() {
        dispatchPrecondition(condition: .onQueue(gate))
        monitor.sync { invalid = true }
    }

    func protectIsolatedStop() {
        dispatchPrecondition(condition: .onQueue(gate))
        monitor.sync {
            guard !finished, !stopping else { return }
            invalid = true
            stopping = true
            timer.cancel()
            let deadline = Self.now + Self.second
            guard Self.send(Self.isolatedStop, to: child.socket),
                  Self.receive(child.socket, until: deadline) == Self.isolatedStop else {
                Self.unconfirmedStop()
            }
        }
    }

    func finish() {
        dispatchPrecondition(condition: .onQueue(gate))
        monitor.sync {
            guard !finished else { return }
            invalid = true
            finished = true
            timer.cancel()
            child.finish()
        }
    }

    private func expire() {
        guard !invalid else { return }
        invalid = true
        gate.async { [weak self] in
            guard let self, !monitor.sync(execute: { self.finished }) else { return }
            revoke()
        }
    }

    private func exchange(_ pulse: UInt64) {
        let start = Self.now
        guard Self.send(pulse, to: child.socket),
              let echo = Self.receive(child.socket, until: start + Self.second),
              echo == pulse || echo == renewed else {
            Self.log.fault("独立守护失联，不能确认冻结，正在退出。")
            _exit(Self.lost)
        }
        renewed = echo
    }

    private func tick() {
        guard !finished, !stopping else { return }
        if Self.now >= renewed + Self.detection { expire() }
        exchange(invalid ? renewed : sample)
        if Self.now >= renewed + Self.detection { expire() }
        guard !invalid, !pending else { return }
        pending = true
        DispatchQueue.main.async { [weak self] in
            let stamp = Self.now
            self?.gate.async { [weak self] in
                guard let self else { return }
                let authorized = valid()
                monitor.async {
                    self.pending = false
                    guard !self.invalid else { return }
                    guard authorized, Self.now < self.renewed + Self.detection else { return self.expire() }
                    self.sample = stamp
                }
            }
        }
    }

    static func handleCommand() {
        let arguments = CommandLine.arguments.dropFirst()
        switch arguments.first {
        case helper, fixture:
            guard arguments.count == 1, let token = parentToken() else { _exit(64) }
            if arguments.first == helper { watch(token) }
            simulate()
        case "guard-check":
            guard arguments.count == 1 else { exit(64) }
            diagnose()
        default: return
        }
    }

    private static func executable() -> String? {
        var path = [CChar](repeating: 0, count: 4096)
        guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { return nil }
        return String(cString: path)
    }

    private static func parentToken() -> audit_token_t? {
        var parent: pid_t = 0
        var token = audit_token_t()
        var pidSize = socklen_t(MemoryLayout.size(ofValue: parent))
        var tokenSize = socklen_t(MemoryLayout.size(ofValue: token))
        var path = [CChar](repeating: 0, count: 4096)
        guard getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERPID, &parent, &pidSize) == 0,
              pidSize == MemoryLayout.size(ofValue: parent), parent > 1, parent == getppid(),
              getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenSize) == 0,
              tokenSize == MemoryLayout.size(ofValue: token),
              proc_pidpath_audittoken(&token, &path, UInt32(path.count)) > 0,
              String(cString: path) == executable(), parent == getppid() else { return nil }
        return token
    }

    private static func watch(_ parent: audit_token_t) -> Never {
        let owner = getppid()
        guard owner > 1, send(ready, to: descriptor),
              var last = receive(descriptor, until: now + 2 * second),
              last > isolatedStop, last <= now, now < last + second, send(last, to: descriptor) else { _exit(65) }
        while getppid() == owner, let pulse = receive(descriptor, until: last + cutoff) {
            let time = now
            guard time >= last, time < last + cutoff else { break }
            if pulse == release { _exit(0) }
            if pulse == isolatedStop {
                let deadline = time + stopLimit
                if send(isolatedStop, to: descriptor),
                   receive(descriptor, until: deadline) == release { _exit(0) }
                break
            }
            guard pulse >= last, pulse <= time else { break }
            if time < last + detection { last = pulse }
            if !send(last, to: descriptor) { break }
        }
        var token = parent
        if getppid() == owner {
            log.fault("未收到安全归还回执，紧急停止持有进程；不计为暂停确认。")
            guard proc_signal_with_audittoken(&token, SIGKILL) == 0 else {
                log.fault("紧急停止失败，无法确认隔离。")
                _exit(72)
            }
        }
        _exit(lost)
    }

    private static func send(_ value: UInt64, to socket: Int32) -> Bool {
        withUnsafeBytes(of: value) { Darwin.send(socket, $0.baseAddress, $0.count, MSG_DONTWAIT) == $0.count }
    }

    private static func receive(_ socket: Int32, until limit: UInt64) -> UInt64? {
        var event = pollfd(fd: socket, events: Int16(POLLIN), revents: 0)
        var value: UInt64 = 0
        var offset = 0
        while offset < MemoryLayout<UInt64>.size {
            let time = now
            guard time > 0, time < limit else { return nil }
            let timeout = Int32(min(100, (limit - time) / 1_000_000 + 1))
            let result = poll(&event, 1, timeout)
            if result == 0 || (result < 0 && errno == EINTR) { continue }
            guard result > 0, event.revents & Int16(POLLIN) != 0 else { return nil }
            let count = withUnsafeMutableBytes(of: &value) {
                recv(socket, $0.baseAddress! + offset, $0.count - offset, MSG_DONTWAIT)
            }
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { return nil }
            offset += count
        }
        return now < limit ? value : nil
    }

    private struct Child {
        let pid: pid_t
        let socket: Int32

        init(command: String) throws {
            var pair: [Int32] = [-1, -1]
            guard let path = executable(), socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw unavailable }
            defer { close(pair[1]) }
            do {
                var enabled: Int32 = 1
                for endpoint in pair {
                    guard fcntl(endpoint, F_SETFD, FD_CLOEXEC) == 0,
                          setsockopt(endpoint, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0
                    else { throw unavailable }
                }
                var actions: posix_spawn_file_actions_t?
                var attributes: posix_spawnattr_t?
                guard posix_spawn_file_actions_init(&actions) == 0 else { throw unavailable }
                defer { posix_spawn_file_actions_destroy(&actions) }
                guard posix_spawnattr_init(&attributes) == 0 else { throw unavailable }
                defer { posix_spawnattr_destroy(&attributes) }
                guard posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)) == 0,
                      posix_spawn_file_actions_adddup2(&actions, pair[1], descriptor) == 0 else { throw unavailable }
                var arguments = [strdup(path), strdup(command), nil]
                defer { arguments.forEach { free($0) } }
                var environment: [UnsafeMutablePointer<CChar>?] = [nil]
                var process: pid_t = 0
                guard arguments[0] != nil, arguments[1] != nil,
                      posix_spawn(&process, path, &actions, &attributes, &arguments, &environment) == 0
                else { throw unavailable }
                pid = process
                socket = pair[0]
            } catch {
                close(pair[0])
                throw error
            }
        }

        func abandon() {
            close(socket)
            DispatchQueue.global().async { while waitpid(pid, nil, 0) < 0 && errno == EINTR {} }
        }

        func status(until limit: UInt64) -> Int32? {
            var status: Int32 = 0
            while now < limit {
                let result = waitpid(pid, &status, WNOHANG)
                if result == pid { return status }
                if result < 0 && errno != EINTR { return nil }
                usleep(2_000)
            }
            return nil
        }

        func finish() {
            guard send(release, to: socket), status(until: now + second) == 0 else {
                log.fault("独立守护归还失败，正在退出。")
                _exit(lost)
            }
            close(socket)
        }
    }
}

private extension RuntimeGuard {
    enum Fault: UInt64, CaseIterable {
        case returned, authorizationExpired, gateBlocked, mainBlocked, pauseMissing, lateHeartbeat, helperExited, ownerBlocked
        case isolatedReturned, isolatedBlocked

        var label: String {
            switch self {
            case .returned: return "持续续租、正常归还"
            case .authorizationExpired: return "授权过期、撤权后确认归还"
            case .gateBlocked: return "授权队列阻塞"
            case .mainBlocked: return "主线程阻塞"
            case .pauseMissing: return "暂停无回执"
            case .lateHeartbeat: return "迟到心跳不可续租"
            case .helperExited: return "守护意外退出"
            case .ownerBlocked: return "持有端停止响应"
            case .isolatedReturned: return "已隔离的原生调用迟于 5 秒结束，不能续权"
            case .isolatedBlocked: return "已隔离的原生调用挂起，独立守护限时结束持有进程"
            }
        }
    }

    static func simulate() -> Never {
        guard let raw = receive(descriptor, until: now + second), let fault = Fault(rawValue: raw) else { _exit(64) }
        let queue = DispatchQueue(label: "lab.guard.fixture")
        queue.async {
            let deadline = now + second
            let revoked = DispatchSemaphore(value: 0)
            guard let guardrail = try? RuntimeGuard(queue: queue, valid: {
                fault != .authorizationExpired || now < deadline
            }, revoke: { revoked.signal() }),
                  guardrail.isActive, send(now, to: descriptor) else { _exit(66) }
            DispatchQueue.global().asyncAfter(deadline: .now() + 13) { [guardrail] in
                withExtendedLifetime(guardrail) { _exit(67) }
            }
            switch fault {
            case .returned, .authorizationExpired:
                queue.asyncAfter(deadline: .now() + 2.6) {
                    guard (revoked.wait(timeout: .now()) == .success) == (fault == .authorizationExpired),
                          guardrail.isActive == (fault == .returned) else { _exit(68) }
                    guardrail.invalidate()
                    guard !guardrail.isActive else { _exit(68) }
                    guardrail.finish()
                    _exit(0)
                }
            case .gateBlocked: sleep(8)
            case .mainBlocked: DispatchQueue.main.async { sleep(8) }
            case .pauseMissing: guardrail.invalidate()
            case .isolatedReturned, .isolatedBlocked:
                guardrail.protectIsolatedStop()
                guard !guardrail.isActive else { _exit(68) }
                if fault == .isolatedBlocked { sleep(12); _exit(68) }
                queue.asyncAfter(deadline: .now() + 6) {
                    guard !guardrail.isActive else { _exit(68) }
                    guardrail.finish()
                    _exit(0)
                }
            case .lateHeartbeat:
                guardrail.monitor.async {
                    usleep(2_400_000)
                    let socket = guardrail.child.socket
                    guard send(now, to: socket), receive(socket, until: now + second) == guardrail.renewed
                    else { _exit(69) }
                    sleep(5)
                }
            case .helperExited:
                guardrail.monitor.async {
                    if !send(release, to: guardrail.child.socket) { _exit(69) }
                }
            case .ownerBlocked: guardrail.monitor.async { sleep(8) }
            }
        }
        dispatchMain()
    }

    static func diagnose() -> Never {
        guard let unarmed = try? Child(command: helper),
              receive(unarmed.socket, until: now + second) == ready else {
            fputs("失败：无法验证未激活的守护。\n", stderr)
            exit(1)
        }
        let failures = DispatchSemaphore(value: 0)
        DispatchQueue.concurrentPerform(iterations: Fault.allCases.count) { index in
            let fault = Fault.allCases[index]
            let result = check(fault)
            if !result.passed { failures.signal() }
            print("\(result.passed ? "通过" : "失败")：\(fault.label) · \(result.detail)")
        }
        guard unarmed.status(until: now + second) == 65 << 8 else {
            fputs("失败：未完成握手的守护未按期退出。\n", stderr)
            exit(1)
        }
        close(unarmed.socket)
        print("通过：未完成握手，守护超时退出")
        exit(failures.wait(timeout: .now()) == .timedOut ? 0 : 1)
    }

    static func check(_ fault: Fault) -> (passed: Bool, detail: String) {
        guard let worker = try? Child(command: fixture) else { return (false, "无法启动隔离样本") }
        guard send(fault.rawValue, to: worker.socket), let start = receive(worker.socket, until: now + 3 * second),
              start <= now else {
            worker.abandon()
            return (false, "未收到就绪确认")
        }
        defer { close(worker.socket) }
        let limit: UInt64 = fault == .isolatedBlocked ? 12 : 7
        guard let status = worker.status(until: start + limit * second) else { return (false, "样本超时") }
        let elapsed = now - start
        let passed: Bool
        switch fault {
        case .returned, .authorizationExpired: passed = status == 0 && elapsed > detection
        case .helperExited: passed = status == lost << 8 && elapsed < detection
        case .isolatedReturned: passed = status == 0 && elapsed > cutoff
        case .isolatedBlocked: passed = status == SIGKILL && elapsed >= 10 * second && elapsed < 12 * second
        default: passed = status == SIGKILL && elapsed >= cutoff - second && elapsed < 7 * second
        }
        return (passed, "\(elapsed / 1_000_000) ms · waitpid=\(status)")
    }
}
