import AppKit
import SwiftUI
import UniformTypeIdentifiers

// Owned by one Desktop login. A stale panel completion must never start a
// job for another login or unhide an old report after the app locked.
@MainActor
final class VolumeBackupController: NSObject {
    let action: BackupJob.Action
    private weak var window: NSWindow?
    private let store: MachineStore
    private let pin: PhonePin
    private let epoch: UUID
    private let lockApplication: @MainActor () -> Void
    private var completion: (@MainActor (MachineRecord?, String?) -> Void)?
    private var picker: NSOpenPanel?
    private var sheet: NSPanel?
    private var job: BackupJob?
    private var dismissed = false

    init(action: BackupJob.Action, window: NSWindow, store: MachineStore, pin: PhonePin, epoch: UUID,
         lockApplication: @escaping @MainActor () -> Void,
         completion: @escaping @MainActor (MachineRecord?, String?) -> Void) {
        self.action = action
        self.window = window
        self.store = store
        self.pin = pin
        self.epoch = epoch
        self.lockApplication = lockApplication
        self.completion = completion
    }

    func present() {
        guard !dismissed, let window, window.attachedSheet == nil else { return dismiss() }
        // Selecting a folder instead of an existing file avoids macOS's
        // Replace prompt entirely. The archive is published exclusively.
        let panel = NSOpenPanel()
        panel.canChooseDirectories = action.exporting
        panel.canChooseFiles = !action.exporting
        panel.canCreateDirectories = false
        panel.allowsMultipleSelection = false
        panel.resolvesAliases = false
        panel.canDownloadUbiquitousContents = false
        panel.canResolveUbiquitousConflicts = false
        panel.isRestorable = false
        panel.sharingType = .none
        panel.treatsFilePackagesAsDirectories = false
        panel.title = action.exporting ? "导出加密卷" : "从加密备份恢复"
        panel.message = action.exporting
            ? "选择备份保存位置。仅复制已关机的 GA05 系统盘和必要配置，恢复时仍需这台 Mac 和原手机。"
            : "选择这台 Mac 导出的 .gabackup 文件。恢复后工作区保持关机，已有卷不会被覆盖。"
        if !action.exporting, let type = UTType(filenameExtension: "gabackup", conformingTo: .data) {
            panel.allowedContentTypes = [type]
        }
        panel.prompt = action.exporting ? "选择保存位置" : "检查备份"
        let lock = NSButton(title: "锁定应用", target: self, action: #selector(lockNow))
        lock.bezelStyle = .rounded
        lock.sizeToFit()
        panel.accessoryView = lock
        picker = panel
        panel.beginSheetModal(for: window) { [weak self, weak panel] response in
            guard let self, let panel, picker === panel, !dismissed else { return }
            picker = nil
            panel.orderOut(nil)
            guard response == .OK, let selected = panel.url else { return dismiss() }
            let target = action.exporting
                ? selected.appending(path: "GrapheneAnchor-\(UUID().uuidString).gabackup", directoryHint: .notDirectory)
                : selected
            DispatchQueue.main.async { [weak self] in self?.start(target) }
        }
    }

    @objc private func lockNow() { lockApplication() }

    private func start(_ target: URL) {
        guard !dismissed, job == nil, completion != nil, let window else { return }
        guard PhonePower.shared.accepts(epoch), (try? store.phonePinData()) == pin.stored else {
            return lockApplication()
        }
        let task = BackupJob(action: action, url: target, store: store, pin: pin, epoch: epoch,
                             requireLock: lockApplication)
        let panel = NSPanel(contentRect: .init(x: 0, y: 0, width: 480, height: 310),
                            styleMask: [.titled], backing: .buffered, defer: true)
        panel.isReleasedWhenClosed = false
        panel.isRestorable = false
        panel.sharingType = .none
        panel.title = action.exporting ? "导出加密卷" : "从加密备份恢复"
        panel.contentViewController = NSHostingController(rootView:
            BackupSheet(job: task, lock: lockApplication, dismiss: { [weak self] in self?.dismiss() }))
        sheet = panel
        job = task
        window.beginSheet(panel) { [weak self, weak panel] _ in
            guard let self, self.sheet === panel else { return }
            self.dismiss()
        }
        task.start { [weak self, weak task] in
            guard let self, let task, self.job === task else { return }
            if dismissed || task.phase == .cancelled || !PhonePower.shared.accepts(epoch) { dismiss() }
        }
    }

    // Global locking hides all content synchronously. Keep the job and
    // controller alive until the background writer has discarded its stage.
    func dismiss() {
        dismissed = true
        let filePicker = picker
        picker = nil
        filePicker?.cancel(nil)
        filePicker?.orderOut(nil)
        if let panel = sheet {
            sheet = nil
            panel.orderOut(nil)
            panel.sheetParent?.endSheet(panel)
            panel.contentViewController = nil
        }
        if let job, !job.phase.terminal {
            job.cancel()
            return
        }
        let result = job?.restored
        let warning = job?.warning
        job = nil
        let callback = completion
        completion = nil
        callback?(result, warning)
    }
}

private struct BackupSheet: View {
    @ObservedObject var job: BackupJob
    let lock: () -> Void
    let dismiss: () -> Void

    private var exporting: Bool { job.action.exporting }
    private var title: String {
        switch job.phase {
        case .preparing: return exporting ? "正在核对系统盘" : "正在核对备份"
        case .waiting(let code): return code == nil ? "正在连接安全机" : "等待手机批准"
        case .transferring: return exporting ? "正在导出加密卷" : "正在恢复工作区"
        case .completed: return exporting ? "加密卷已导出" : "工作区已恢复"
        case .publishedUnconfirmed: return "已发布，结果待核对"
        case .failed: return exporting ? "导出未完成" : "恢复未完成"
        case .cancelling, .cancelled: return "正在取消"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Image(systemName: symbol).font(.title2).foregroundStyle(.secondary).accessibilityHidden(true)
                Text(title).font(.title3.bold()).accessibilityAddTraits(.isHeader)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    if let label = job.volumeLabel {
                        Text("GA05 · 卷 ID  \(label)").font(.system(.body, design: .monospaced))
                    }
                    if let date = job.backupDate {
                        Text("备份时间  \(date.formatted(date: .abbreviated, time: .standard))")
                            .foregroundStyle(.secondary)
                    }
                    Text(verbatim: job.url.path).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    switch job.phase {
                    case .waiting(let code):
                        if let code {
                            Text(verbatim: code).font(.system(.title, design: .monospaced).bold())
                                .accessibilityLabel("核对码 \(code)")
                        }
                        Text("在原手机上核对方向、卷和路径。拒绝或审批超时将锁定应用。")
                    case .completed:
                        Text(exporting ? "备份不包含解密密钥。恢复时需要原手机和这台 Mac。" :
                                         "已恢复到关机状态。启动仍需要手机批准。")
                    case .publishedUnconfirmed:
                        Text(job.warning ?? "").fixedSize(horizontal: false, vertical: true)
                    case .failed(let reason): Text(reason).fixedSize(horizontal: false, vertical: true)
                    case .preparing, .transferring:
                        ProgressView(value: job.fraction).accessibilityLabel(title)
                        Text(job.fraction, format: .percent.precision(.fractionLength(0)))
                            .font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                    case .cancelling, .cancelled: ProgressView().controlSize(.small)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }.privacySensitive()
            HStack {
                Button("锁定应用", action: lock)
                Spacer()
                if job.phase.terminal {
                    Button("完成", action: dismiss).keyboardShortcut(.defaultAction)
                } else {
                    Button(cancelLabel) { job.cancel() }
                        .keyboardShortcut(.cancelAction)
                        .disabled(job.phase == .cancelling)
                }
            }
        }
        .padding(22)
        .frame(width: 480, height: 334)
    }

    private var symbol: String {
        switch job.phase {
        case .completed: return "checkmark.circle"
        case .failed, .publishedUnconfirmed: return "exclamationmark.triangle"
        case .waiting: return "iphone"
        default: return exporting ? "externaldrive.badge.plus" : "externaldrive.badge.checkmark"
        }
    }

    private var cancelLabel: String {
        if case .waiting = job.phase { return "取消并锁定" }
        return "取消"
    }
}
