import Foundation

extension MachineStore {
    func copyMachineFiles(from original: MachineRecord, into volume: URL) throws {
        try requireCurrent(original)
        for name in Self.machineFiles {
            try Self.copyMachineFile(original.folder.appending(path: name), into: volume)
        }
        try requireCurrent(original)
    }

    private static func copyMachineFile(_ source: URL, into volume: URL) throws {
        let before = try requireFile(source)
        let input = open(source.path, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC | O_SHLOCK)
        guard input >= 0 else { throw LabError("原工作区文件不可用或正被占用：\(source.lastPathComponent)。") }
        defer { close(input) }
        var opened = stat()
        guard fstat(input, &opened) == 0, opened.st_dev == before.st_dev, opened.st_ino == before.st_ino else {
            throw LabError("原工作区文件已被替换。")
        }
        let destination = volume.appending(path: source.lastPathComponent)
        let output = open(destination.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW_ANY | O_CLOEXEC, 0o600)
        guard output >= 0 else { throw LabError("无法在加密盘内创建文件。") }
        defer { close(output) }
        var result = stat()
        guard fstat(output, &result) == 0, result.st_dev != before.st_dev,
              fcopyfile(input, output, nil, copyfile_flags_t(COPYFILE_DATA_SPARSE | COPYFILE_DATA)) == 0,
              fsync(output) == 0, fstat(output, &result) == 0, result.st_size == before.st_size else {
            throw LabError("无法完整写入加密副本，请检查可用空间。原工作区没有被替换。")
        }
        let after = try requireFile(source)
        guard before.st_dev == after.st_dev, before.st_ino == after.st_ino, before.st_size == after.st_size,
              before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec else {
            throw LabError("复制期间原工作区发生变化，已取消。")
        }
    }
}
