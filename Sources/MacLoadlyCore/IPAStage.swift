import CryptoKit
import Darwin
import Foundation

public protocol IPAInputFailure: LocalizedError {}

public enum IPAStage {
    private struct Failure: IPAInputFailure {
        let message: String
        var errorDescription: String? { message }
    }

    public static func snapshot(from source: URL, to destination: URL) throws {
        if clonefile(source.path, destination.path, 0) == 0 { return }
        try FileManager.default.copyItem(at: source, to: destination)
    }

    public static func cache(_ source: URL, in folder: URL) throws -> URL {
        let manager = FileManager.default
        let temporary: URL
        do {
            try manager.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let input = try FileHandle(forReadingFrom: source)
            defer { try? input.close() }
            var name = Array(folder.appendingPathComponent(".partial-XXXXXX").path.utf8CString)
            let descriptor = mkstemp(&name)
            guard descriptor >= 0 else { throw CocoaError(.fileWriteUnknown) }
            temporary = URL(fileURLWithPath: String(cString: name))
            do {
                let output = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
                defer { try? output.close() }
                var digest = SHA256()
                while let bytes = try input.read(upToCount: 1_048_576), !bytes.isEmpty {
                    digest.update(data: bytes)
                    try output.write(contentsOf: bytes)
                }
                let filename = digest.finalize().map { String(format: "%02x", $0) }.joined()
                let destination = folder.appendingPathComponent(filename + ".ipa")
                let cached = manager.fileExists(atPath: destination.path)
                try inspect(cached ? destination : temporary)
                if !cached {
                    try output.synchronize()
                    try manager.moveItem(at: temporary, to: destination)
                }
                try? manager.removeItem(at: temporary)
                return destination
            } catch {
                try? manager.removeItem(at: temporary)
                throw error
            }
        } catch let failure as Failure {
            throw failure
        } catch {
            throw Failure(message: "Không sao chép được IPA vào thư viện.")
        }
    }

    private static func inspect(_ source: URL) throws {
        let preview: IPAPreview
        do {
            preview = try IPAInspection.preview(source)
        } catch {
            throw Failure(message: error.localizedDescription)
        }
        if preview.encrypted == true {
            throw Failure(message: "IPA bị mã hóa FairPlay, không thể ký lại.")
        }
        guard let bundle = preview.bundle_id, !bundle.isEmpty else {
            throw Failure(message: "IPA thiếu Bundle ID hợp lệ.")
        }
    }
}
