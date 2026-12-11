import CArchive
import Darwin
import Foundation
import Security

public struct IPAPreview: Sendable {
    public let display_name: String?
    public let bundle_id: String?
    public let version: String?
    public let minimum_os: String?
    public let platform: String?
    public let encrypted: Bool?
    public let icon: Data?
    public let has_embedded_provision: Bool?

    public var canInstall: Bool {
        encrypted != true && (platform == "ios" || platform == nil) && !(bundle_id ?? "").isEmpty
    }
}

public enum IPAInspection {
    public enum InspectionStep: Equatable, Sendable {
        case scanningFiles(Int)
        case readingAppInfo
        case locatingExecutableAndIcons
        case checkingEncryption
        case readingIcon
        case preparingPreview
    }

    public enum ExtractionStep: Equatable, Sendable {
        case scanningArchive
        case extractingEntries(completed: Int, total: Int)
        case validatingFiles
    }

    public static func preview(_ url: URL, progress: (InspectionStep) -> Void = { _ in }) throws -> IPAPreview {
        try Task.checkCancellation()
        let result = try inspect(url, progress: progress).preview
        try Task.checkCancellation()
        return result
    }

    public struct SignedInfo: Encodable {
        public let bundle_id: String
        public let display_name: String?
        public let expires_at: String
        public let team_id: String?
        public let icon: Data?

        private enum CodingKeys: String, CodingKey {
            case bundle_id, display_name, expires_at, team_id
        }
    }

    public static func signedInfo(_ url: URL, udid: String, now: Date = Date()) throws -> SignedInfo {
        let result = try inspect(url)
        guard result.preview.encrypted != true else { throw ProfileError.encrypted }
        guard let bundle = result.preview.bundle_id, !bundle.isEmpty else { throw ProfileError.bundleIdentifier }
        var profile: Data?
        try visitFiles(in: url) { path, reader in
            if path == result.app + "embedded.mobileprovision" {
                guard profile == nil, reader.size <= 4 * 1_024 * 1_024 else { throw ProfileError.invalid }
                profile = try reader.readFile(upTo: 4 * 1_024 * 1_024)
            }
        }
        guard let profile else { throw ProfileError.invalid }
        let values = try verifiedProfile(profile)
        guard let expiry = values["ExpirationDate"] as? Date, expiry > now else { throw ProfileError.expired }
        guard (values["ProvisionedDevices"] as? [String])?.contains(where: {
            RenewalPolicy.deviceKey($0) == RenewalPolicy.deviceKey(udid)
        }) == true else {
            throw ProfileError.device
        }
        let entitlements = values["Entitlements"] as? [String: Any]
        let team = (values["TeamIdentifier"] as? [String])?.first
            ?? entitlements?["com.apple.developer.team-identifier"] as? String
        return SignedInfo(bundle_id: bundle, display_name: result.preview.display_name,
                          expires_at: ISO8601DateFormatter().string(from: expiry), team_id: team,
                          icon: result.preview.icon)
    }

    static func verifiedProfile(_ data: Data) throws -> [String: Any] {
        guard data.count <= 4 * 1_024 * 1_024, let values = try? PropertyListSerialization.propertyList(
            from: verifiedCMS(data), format: nil
        ) as? [String: Any] else { throw ProfileError.invalid }
        return values
    }

    private static func verifiedCMS(_ data: Data) throws -> Data {
        var decoder: CMSDecoder?
        guard CMSDecoderCreate(&decoder) == errSecSuccess, let decoder else { throw ProfileError.invalid }
        let updated = data.withUnsafeBytes { bytes -> OSStatus in
            guard let base = bytes.baseAddress, !bytes.isEmpty else { return errSecDecode }
            return CMSDecoderUpdateMessage(decoder, base, bytes.count)
        }
        guard updated == errSecSuccess, CMSDecoderFinalizeMessage(decoder) == errSecSuccess else {
            throw ProfileError.invalid
        }
        var count = 0
        guard CMSDecoderGetNumSigners(decoder, &count) == errSecSuccess, count > 0 else { throw ProfileError.invalid }
        for index in 0..<count {
            // Match the previous CMS integrity check; iOS evaluates trust during installation.
            var status = CMSSignerStatus.unsigned
            guard CMSDecoderCopySignerStatus(decoder, index, SecPolicyCreateBasicX509(), false, &status, nil, nil) == errSecSuccess,
                  status == .valid else { throw ProfileError.invalid }
        }
        var content: CFData?
        guard CMSDecoderCopyContent(decoder, &content) == errSecSuccess, let content else { throw ProfileError.invalid }
        return content as Data
    }

    private static func inspect(
        _ url: URL, progress: (InspectionStep) -> Void = { _ in }
    ) throws -> (preview: IPAPreview, app: String) {
        var app: String?
        var plist: Data?
        var entries: [String: Int64] = [:]
        progress(.scanningFiles(0))
        try visitFiles(in: url) { path, reader in
            guard entries.updateValue(reader.size, forKey: path) == nil else {
                throw InspectionError.invalidArchive
            }
            if let name = mainAppName(in: path) {
                guard app == nil else { throw InspectionError.ambiguousApp }
                app = "Payload/\(name)/"
                plist = try reader.readFile(upTo: 4 * 1_024 * 1_024)
            }
            if entries.count.isMultiple(of: 256) { progress(.scanningFiles(entries.count)) }
        }
        guard let app, let plist else { throw InspectionError.missingApp }
        progress(.readingAppInfo)
        guard let info = try? PropertyListSerialization.propertyList(from: plist, format: nil) as? [String: Any] else {
            throw InspectionError.invalidPlist
        }
        let executable = (info["CFBundleExecutable"] as? String).flatMap { name in
            name.isEmpty || name.contains("/") ? nil : app + name
        }
        let iconNames = iconPaths(in: entries, under: app, info: info)
        var encrypted: Bool?
        var icons: [String: Data] = [:]
        if executable.flatMap({ entries[$0] }) != nil || !iconNames.isEmpty {
            progress(.locatingExecutableAndIcons)
            let requestedIcons = Set(iconNames)
            try visitFiles(in: url) { path, reader in
                if path == executable {
                    progress(.checkingEncryption)
                    encrypted = try MachOEncryption.isEncrypted(in: reader)
                } else if requestedIcons.contains(path) {
                    progress(.readingIcon)
                    icons[path] = try? reader.readFile(upTo: iconSizeLimit)
                }
            }
        }
        progress(.preparingPreview)
        let displayName = info["CFBundleDisplayName"] as? String
        let preview = IPAPreview(
            display_name: displayName.flatMap { $0.isEmpty ? nil : $0 } ?? info["CFBundleName"] as? String,
            bundle_id: info["CFBundleIdentifier"] as? String,
            version: info["CFBundleShortVersionString"] as? String,
            minimum_os: info["MinimumOSVersion"] as? String,
            platform: platform(info),
            encrypted: encrypted,
            icon: iconNames.lazy.compactMap { icons[$0] }.first,
            has_embedded_provision: entries[app + "embedded.mobileprovision"] != nil
        )
        return (preview, app)
    }

    private static func visitFiles(
        in url: URL,
        visit: (String, ArchiveEntryReader) throws -> Void
    ) throws {
        try visitEntries(in: url) { archive, entry, path in
            guard archive_entry_filetype(entry) == S_IFREG else { return }
            let size = archive_entry_size(entry)
            guard size >= 0 else { throw InspectionError.invalidArchive }
            try visit(path, ArchiveEntryReader(archive: archive, size: size))
        }
    }

    private static func visitEntries(
        in url: URL,
        visit: (OpaquePointer, OpaquePointer, String) throws -> Void
    ) throws {
        guard let archive = archive_read_new() else { throw InspectionError.invalidArchive }
        defer { archive_read_free(archive) }
        guard archive_read_support_format_zip_seekable(archive) == 0,
              archive_read_open_filename(archive, url.path, 32 * 1_024) == 0 else {
            throw InspectionError.invalidArchive
        }

        var entry: OpaquePointer?
        while true {
            try Task.checkCancellation()
            let status = archive_read_next_header(archive, &entry)
            if status == 1 { return } // ARCHIVE_EOF
            guard status == 0, let entry else { throw InspectionError.invalidArchive }
            guard let pathname = archive_entry_pathname_utf8(entry),
                  let path = String(validatingUTF8: pathname) else { throw InspectionError.invalidArchive }
            try visit(archive, entry, path)
        }
    }

    private static func mainAppName(in path: String) -> String? {
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        guard components.count == 3, components[0] == "Payload",
              components[1].hasSuffix(".app"), components[2] == "Info.plist" else { return nil }
        return String(components[1])
    }

    // Callers pass a private, newly-created directory. Links are added after
    // regular files, so archive paths can never traverse a link during extraction.
    static func extractApp(from url: URL, to directory: URL,
                           progress: (ExtractionStep) -> Void = { _ in }) throws -> URL {
        progress(.scanningArchive)
        var appNames = Set<String>()
        var totalEntries = 0
        try visitEntries(in: url) { _, _, path in
            let parts = try archivePath(path)
            if parts.count >= 3, parts[0] == "Payload", parts[1].hasSuffix(".app") {
                appNames.insert(parts[1])
                totalEntries += 1
            }
        }
        guard appNames.count == 1, let appName = appNames.first else {
            throw appNames.isEmpty ? InspectionError.missingApp : InspectionError.ambiguousApp
        }
        let root = directory.resolvingSymlinksInPath()
        let bundle = root.appendingPathComponent("Payload", isDirectory: true)
            .appendingPathComponent(appName, isDirectory: true)
        var links: [(url: URL, path: [String], target: String)] = []
        var paths = Set<String>()
        var extractedEntries = 0
        var lastReportedPercent = -1
        try visitEntries(in: url) { archive, entry, path in
            let parts = try archivePath(path)
            guard parts.starts(with: ["Payload", appName]) else { return }
            if parts.count > 2 {
                // Each previous entry has finished when we reach the next one.
                let completed = min(extractedEntries, totalEntries)
                let percent = Int(100 * Double(completed) / Double(totalEntries))
                if percent != lastReportedPercent {
                    progress(.extractingEntries(completed: completed, total: totalEntries))
                    lastReportedPercent = percent
                }
                extractedEntries += 1
            }
            let target = parts.dropFirst(2).reduce(bundle) { $0.appendingPathComponent($1) }
            guard paths.insert(target.path).inserted, archive_entry_hardlink(entry) == nil else {
                throw InspectionError.unsafePath
            }
            let type = archive_entry_filetype(entry)
            let files = FileManager.default
            if type == S_IFDIR {
                try files.createDirectory(at: target, withIntermediateDirectories: true)
                return
            }
            guard parts.count > 2 else { throw InspectionError.unsafePath }
            try files.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
            if type == S_IFLNK {
                guard let name = archive_entry_symlink_utf8(entry), let link = String(validatingUTF8: name),
                      !link.isEmpty, !link.hasPrefix("/") else { throw InspectionError.unsafePath }
                let parent = target.deletingLastPathComponent()
                let resolved = parent.appendingPathComponent(link).standardizedFileURL
                guard isInside(resolved, bundle) else { throw InspectionError.unsafePath }
                links.append((target, Array(parts.dropFirst(2)), link))
                return
            }
            guard type == S_IFREG else { throw InspectionError.unsafePath }
            let mode = archive_entry_perm(entry) & 0o777
            let fd = open(target.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode == 0 ? 0o644 : mode)
            guard fd >= 0 else { throw InspectionError.unsafePath }
            defer { close(fd) }
            guard archive_read_data_into_fd(archive, fd) == 0 else { throw InspectionError.invalidArchive }
        }
        progress(.validatingFiles)
        var linkTargets: [[String]: String] = [:]
        for link in links {
            guard linkTargets.updateValue(link.target, forKey: normalizedPath(link.path)) == nil else {
                throw InspectionError.unsafePath
            }
        }
        for link in links {
            try validateLink(link.path, targets: linkTargets)
            try FileManager.default.createSymbolicLink(atPath: link.url.path, withDestinationPath: link.target)
        }
        for link in links {
            guard isInside(link.url.resolvingSymlinksInPath(), bundle) else { throw InspectionError.unsafePath }
        }
        let plist = bundle.appendingPathComponent("Info.plist")
        let values = try? plist.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard values?.isRegularFile == true, values?.isSymbolicLink == false else { throw InspectionError.missingApp }
        return bundle
    }

    private static func archivePath(_ path: String) throws -> [String] {
        let parts = path.split(separator: "/")
        guard !path.hasPrefix("/"), !parts.contains("..") else { throw InspectionError.unsafePath }
        return parts.filter { $0 != "." }.map(String.init)
    }

    private static func isInside(_ url: URL, _ directory: URL) -> Bool {
        url.path == directory.path || url.path.hasPrefix(directory.path + "/")
    }

    private static func validateLink(_ path: [String], targets: [[String]: String]) throws {
        var pending = Array(path.reversed())
        var resolved: [String] = []
        var followed = 0
        while let component = pending.popLast() {
            switch component {
            case ".": continue
            case "..":
                guard !resolved.isEmpty else { throw InspectionError.unsafePath }
                resolved.removeLast()
            default:
                resolved.append(component)
                if let target = targets[normalizedPath(resolved)] {
                    followed += 1
                    guard followed <= 40 else { throw InspectionError.unsafePath }
                    resolved.removeLast()
                    pending.append(contentsOf: target.split(separator: "/").reversed().map(String.init))
                }
            }
        }
    }

    private static func normalizedPath(_ path: [String]) -> [String] {
        path.map { $0.folding(options: .caseInsensitive, locale: nil).decomposedStringWithCanonicalMapping }
    }

    private static let iconSizeLimit = 1_024 * 1_024

    private static func iconPaths(
        in entries: [String: Int64], under app: String, info: [String: Any]
    ) -> [String] {
        var names: [String] = []
        for key in ["CFBundleIcons", "CFBundleIcons~ipad"] {
            guard let icons = info[key] as? [String: Any],
                  let primary = icons["CFBundlePrimaryIcon"] as? [String: Any] else { continue }
            names.append(contentsOf: primary["CFBundleIconFiles"] as? [String] ?? [])
            if let name = primary["CFBundleIconName"] as? String { names.append(name) }
        }
        names.append(contentsOf: info["CFBundleIconFiles"] as? [String] ?? [])
        if let name = info["CFBundleIconFile"] as? String { names.append(name) }
        let stems = names.lazy.map { $0.lowercased() }
            .map { $0.hasSuffix(".png") ? String($0.dropLast(4)) : $0 }
            .filter { !$0.isEmpty }
        let preferred = Array(stems)
        let rankedEntries = entries.compactMap { path, size -> (path: String, size: Int64, priority: Int)? in
            guard path.hasPrefix(app), size <= iconSizeLimit else { return nil }
            let file = path.dropFirst(app.count).lowercased()
            guard file.hasSuffix(".png"), !file.contains("/"),
                  let priority = (preferred.isEmpty ? ["appicon", "icon"] : preferred)
                    .firstIndex(where: { file.hasPrefix($0) }) else { return nil }
            return (path, size, priority)
        }
        return rankedEntries.sorted { left, right in
            if left.priority != right.priority { return left.priority < right.priority }
            if left.size != right.size { return left.size > right.size }
            return left.path < right.path
        }.prefix(4).map(\.path)
    }

    private static func platform(_ info: [String: Any]) -> String? {
        let platforms = ["iphoneos": "ios", "appletvos": "tvos", "watchos": "watchos",
                         "macosx": "macos", "xros": "visionos"]
        for name in info["CFBundleSupportedPlatforms"] as? [String] ?? [] {
            if let platform = platforms[name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()] {
                return platform
            }
        }
        let families = info["UIDeviceFamily"] as? [Int] ?? (info["UIDeviceFamily"] as? Int).map { [$0] } ?? []
        let platformsByFamily = [1: "ios", 2: "ios", 3: "tvos", 4: "watchos", 7: "visionos"]
        let detected = Set(families.compactMap { platformsByFamily[$0] })
        if detected.contains("ios") { return "ios" }
        return detected.count == 1 ? detected.first : nil
    }
}

private enum ProfileError: LocalizedError {
    case invalid, expired, device, encrypted, bundleIdentifier

    var errorDescription: String? {
        switch self {
        case .invalid: return "[E_EMBEDDED_PROFILE] Không xác minh được provisioning profile trong IPA."
        case .expired: return "[E_EMBEDDED_EXPIRED] Provisioning profile có sẵn đã hết hạn hoặc thiếu ngày hết hạn."
        case .device: return "[E_EMBEDDED_DEVICE] Provisioning profile không liệt kê iPhone đã chọn."
        case .encrypted: return "[E_IPA_ENCRYPTED] IPA bị mã hóa FairPlay."
        case .bundleIdentifier: return "[E_IPA_BUNDLE_ID] IPA thiếu Bundle ID hợp lệ."
        }
    }
}

private enum InspectionError: LocalizedError {
    case invalidArchive, missingApp, ambiguousApp, invalidPlist, entryTooLarge, unsafePath

    var errorDescription: String? {
        let detail: String
        switch self {
        case .invalidArchive: detail = "File IPA bị hỏng hoặc không phải ZIP hợp lệ."
        case .missingApp: detail = "Không tìm thấy Info.plist của app trong Payload."
        case .ambiguousApp: detail = "IPA chứa nhiều app chính trong Payload."
        case .invalidPlist: detail = "Info.plist của app không hợp lệ."
        case .entryTooLarge: detail = "Metadata hoặc biểu tượng trong IPA vượt giới hạn đọc."
        case .unsafePath: detail = "Đã chặn đường dẫn không an toàn trong IPA."
        }
        return "[E_ADD_READ_IPA] \(detail)"
    }
}

private final class ArchiveEntryReader {
    let size: Int64
    private let archive: OpaquePointer
    private var offset: Int64 = 0

    init(archive: OpaquePointer, size: Int64) {
        self.archive = archive
        self.size = size
    }

    func readFile(upTo limit: Int) throws -> Data {
        guard size <= limit else { throw InspectionError.entryTooLarge }
        return try read(Int(size), at: 0)
    }

    func read(_ count: Int, at position: Int64) throws -> Data {
        guard position >= offset, position <= size, Int64(count) <= size - position else {
            throw InspectionError.invalidArchive
        }
        if offset < position {
            var buffer = Data(count: 32 * 1_024)
            while offset < position {
                let length = Int(min(Int64(buffer.count), position - offset))
                try buffer.withUnsafeMutableBytes { try readExactly($0.baseAddress!, count: length) }
            }
        }
        var data = Data(count: count)
        if count > 0 {
            try data.withUnsafeMutableBytes { try readExactly($0.baseAddress!, count: count) }
        }
        return data
    }

    private func readExactly(_ bytes: UnsafeMutableRawPointer, count: Int) throws {
        var remaining = count
        while remaining > 0 {
            try Task.checkCancellation()
            let amount = archive_read_data(archive, bytes.advanced(by: count - remaining), min(remaining, 64 * 1_024))
            guard amount > 0 else { throw InspectionError.invalidArchive }
            offset += Int64(amount)
            remaining -= amount
        }
    }
}

private enum MachOEncryption {
    static func isEncrypted(in reader: ArchiveEntryReader) throws -> Bool? {
        guard reader.size >= 8 else { return nil }
        let header = try reader.read(8, at: 0)
        let magic = integer(header, at: 0, bytes: 4, littleEndian: false)
        let fat32: UInt64 = 0xCAFEBABE
        let fat64: UInt64 = 0xCAFEBABF
        let fat32Swapped: UInt64 = 0xBEBAFECA
        let fat64Swapped: UInt64 = 0xBFBAFECA
        switch magic {
        case fat32, fat64, fat32Swapped, fat64Swapped:
            let littleEndian = magic == fat32Swapped || magic == fat64Swapped
            let uses64BitOffsets = magic == fat64 || magic == fat64Swapped
            let offsetBytes = uses64BitOffsets ? 8 : 4
            let recordSize = uses64BitOffsets ? 32 : 20
            let count = Int(integer(header, at: 4, bytes: 4, littleEndian: littleEndian))
            guard (1...128).contains(count), 8 + count * recordSize <= reader.size else { return nil }
            let table = try reader.read(count * recordSize, at: 8)
            var slices: [Int64] = []
            for index in 0..<count {
                let offset = integer(table, at: index * recordSize + 8, bytes: offsetBytes, littleEndian: littleEndian)
                guard offset >= 8 + count * recordSize, offset <= reader.size - 8 else { return nil }
                slices.append(Int64(offset))
            }
            let ordered = Array(Set(slices)).sorted()
            var hasUnknownSlice = false
            for (index, offset) in ordered.enumerated() {
                let end = index + 1 < ordered.count ? ordered[index + 1] : reader.size
                guard end - offset >= 8 else { return nil }
                let slice = try reader.read(8, at: offset)
                let encrypted = try thinHeader(slice, at: offset, endingAt: end, in: reader)
                if encrypted == true { return true }
                if encrypted == nil { hasUnknownSlice = true }
            }
            return hasUnknownSlice ? nil : false
        default:
            return try thinHeader(header, at: 0, endingAt: reader.size, in: reader)
        }
    }

    private static func thinHeader(
        _ header: Data, at start: Int64, endingAt end: Int64, in reader: ArchiveEntryReader
    ) throws -> Bool? {
        let magic = integer(header, at: 0, bytes: 4, littleEndian: false)
        let littleEndian: Bool
        let headerSize: Int64
        switch magic {
        case 0xFEEDFACE: (littleEndian, headerSize) = (false, 28)
        case 0xFEEDFACF: (littleEndian, headerSize) = (false, 32)
        case 0xCEFAEDFE: (littleEndian, headerSize) = (true, 28)
        case 0xCFFAEDFE: (littleEndian, headerSize) = (true, 32)
        default: return nil
        }
        guard end - start >= headerSize else { return nil }
        let layout = try reader.read(8, at: start + 16)
        let commands = Int(integer(layout, at: 0, bytes: 4, littleEndian: littleEndian))
        let commandBytes = Int64(integer(layout, at: 4, bytes: 4, littleEndian: littleEndian))
        guard commandBytes <= end - start - headerSize, Int64(commands) <= commandBytes / 8 else {
            return nil
        }
        let limit = start + headerSize + commandBytes
        var position = start + headerSize
        for _ in 0..<commands {
            guard position <= limit - 8 else { return nil }
            let command = try reader.read(8, at: position)
            let identifier = integer(command, at: 0, bytes: 4, littleEndian: littleEndian)
            let size = Int64(integer(command, at: 4, bytes: 4, littleEndian: littleEndian))
            guard size >= 8, size <= limit - position else { return nil }
            if identifier == 0x21 || identifier == 0x2C {
                guard size >= 20 else { return nil }
                let identifier = try reader.read(4, at: position + 16)
                return integer(identifier, at: 0, bytes: 4, littleEndian: littleEndian) != 0
            }
            position += size
        }
        return position == limit ? false : nil
    }

    private static func integer(_ data: Data, at start: Int, bytes: Int, littleEndian: Bool) -> UInt64 {
        var value: UInt64 = 0
        for index in 0..<bytes {
            let offset = littleEndian ? start + bytes - index - 1 : start + index
            value = (value << 8) | UInt64(data[offset])
        }
        return value
    }
}
