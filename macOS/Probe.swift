import Foundation
import Virtualization

@MainActor
final class Probe: NSObject, VZGraphicsDisplayObserver {
    let folder: URL
    let disk: EncryptedDisk
    private let target: Int
    private let faults = DispatchQueue(label: "lab.faults", qos: .userInteractive)
    private weak var activeWorkspace: Workspace?
    private var samples: [FreezeReport] = []
    private var expecting: String?
    private var finishing = false
    private var frameRequest: (size: CGSize, ready: () -> Void)?

    init(store: MachineStore, original: MachineRecord, arguments: [String]) throws {
        guard arguments.first == "probe", arguments.count <= 2,
              let count = Int(arguments.dropFirst().first ?? "10"), (1...100).contains(count) else {
            throw LabError("用法：macOS/lab [probe [每种故障的次数，1–100]]")
        }
        target = count * 2
        folder = store.root.appending(path: "Probe-\(UUID().uuidString)", directoryHint: .isDirectory)
        try store.requireCurrent(original)
        guard !original.isEncrypted, original.settings.passwordCheck == nil, mkdir(folder.path, 0o700) == 0 else {
            throw LabError("无法创建临时测量副本。")
        }
        print("正在将测试机复制到临时加密盘，请等待复制完成…")
        do {
            let session = try EncryptedDisk.createProbe(in: folder)
            do {
                try store.copyMachineFiles(from: original, into: session.volume)
            } catch {
                try session.close()
                throw error
            }
            disk = session
        } catch {
            try EncryptedDisk.requireClosed(folder.appending(path: EncryptedDisk.fileName))
            try? FileManager.default.removeItem(at: folder)
            throw error
        }
        super.init()
    }

    func start(_ workspace: Workspace) {
        activeWorkspace = workspace
        print("启动临时加密副本，预热 15 秒，测量 \(target) 次暂停和恢复。")
        fflush(stdout)
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(60 + target * 4)) { [self] in
            abort("测量超时")
        }
        workspace.authorize()
    }

    private func waitForFrame(_ workspace: Workspace, size: CGSize, ready: @escaping () -> Void) {
        frameRequest = (size, ready)
        workspace.requestProbeFrame(size: size, observer: self)
    }

    nonisolated func displayDidEndReconfiguration(_ display: VZGraphicsDisplay) {
        let size = display.sizeInPixels
        display.removeObserver(self)
        DispatchQueue.main.async { [self] in
            guard !finishing else { return }
            guard let request = frameRequest, request.size == size else { return abort("客机返回了非预期显示尺寸") }
            frameRequest = nil
            print("已收到客机新画面：\(Int(size.width)) × \(Int(size.height))")
            fflush(stdout)
            request.ready()
        }
    }

    private func scheduleFault(_ workspace: Workspace) {
        let silent = samples.count.isMultiple(of: 2)
        let delay = samples.isEmpty ? 0.0 : 0.3 + Double((samples.count / 2 * 11) % 100) / 1000
        expecting = silent ? "静默失联" : "手机锁屏"
        let inject = DispatchWorkItem {
            workspace.disconnect(silent: silent)
        }
        faults.asyncAfter(deadline: .now() + delay, execute: inject)
    }

    func observe(_ next: LabState, workspace: Workspace, display: VZVirtualMachineView) {
        guard !finishing else { return }
        switch next {
        case .running:
            guard !display.isHidden, display.virtualMachine === workspace.machine, expecting == nil else {
                return abort("未正常恢复显示或意外恢复")
            }
            if samples.isEmpty {
                DispatchQueue.main.asyncAfter(deadline: .now() + 15) { [self] in
                    guard !finishing else { return }
                    waitForFrame(workspace, size: CGSize(width: 1600, height: 1000)) { [self] in
                        scheduleFault(workspace)
                    }
                }
            } else if samples.count == target {
                waitForFrame(workspace, size: CGSize(width: 1920, height: 1200)) { [self] in
                    finish(workspace)
                }
            } else { scheduleFault(workspace) }
        case .paused(let report):
            guard display.isHidden, display.virtualMachine == nil else { return abort("冻结后视图仍连接") }
            guard report.cause == expecting else { return abort("非预期冻结：\(report.cause)") }
            samples.append(report)
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { [self] in
                guard !finishing else { return }
                expecting = nil
                workspace.authorize()
            }
        case .failed(let reason): abort(reason)
        case .stopped(let reason): abort(reason ?? "客机意外关机")
        case .overdue: print("超过 10 秒，冻结超限，等待实际结果")
        default: break
        }
    }

    private func finish(_ workspace: Workspace) {
        finishing = true
        workspace.stop { [self] error in
            if let error { return abort(error.localizedDescription) }
            for cause in ["手机锁屏", "静默失联"] {
                let records = samples.filter { $0.cause == cause }
                let worst = records.map(\.total).max() ?? .zero
                print("\(cause)：\(records.count) 次，最慢 \(worst / .milliseconds(1)) ms")
            }
            let missed = samples.filter { !$0.withinBudget }.count
            let slow = samples.filter(\.needsOptimization).count
            print("确认恢复 \(samples.count) 次，待优化：\(slow) 次，超过 10 秒：\(missed) 次")
            cleanup()
            exit(missed == 0 ? 0 : 1)
        }
    }

    func abort(_ reason: String) {
        fputs("测量失败：\(reason)\n", stderr)
        guard let activeWorkspace else {
            cleanup()
            exit(1)
        }
        guard !finishing else { leaveCopy() }
        finishing = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { self.leaveCopy() }
        activeWorkspace.stop { [self] error in
            guard error == nil else { leaveCopy() }
            cleanup()
            exit(1)
        }
    }

    private func leaveCopy() -> Never {
        fputs("无法确认测试机已停止，保留测试副本：\(folder.path)\n", stderr)
        exit(1)
    }

    private func cleanup() {
        do {
            try disk.close()
            try FileManager.default.removeItem(at: folder)
        } catch {
            fputs("测试副本未清理：\(folder.path) · \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }
}
