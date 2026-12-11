import Darwin
import Foundation
import Security

public enum IPASigner {
    public enum Step: Equatable, Sendable {
        case checkingSignature
        case readingSource(IPAInspection.InspectionStep)
        case checkingProfile
        case extractingIPA(IPAInspection.ExtractionStep)
        case configuringBundle
        case embeddingProfile
        case preparingEntitlements
        case signingComponents
        case signingComponent(name: String, completed: Int)
        case signedComponents(Int)
        case signingApp
        case packagingIPA
        case packagingEntries(completed: Int, total: Int)
        case finalizingIPA
    }

    public static var available: Bool {
        guard let library = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW | RTLD_LOCAL) else { return false }
        defer { dlclose(library) }
        return dlsym(library, "SecCodeSignerRemoteCreate") != nil && dlsym(library, "SecCodeSignerRemoteAddSignature") != nil
    }

    public struct Request: Decodable {
        let input: String
        let output: String
        let pkcs12: Data
        let password: String
        let profile: String
        let intermediate: String?
        let bundleID: String?
        let displayName: String?
        let bundleVersion: String?
        let removeExtensions: Bool
        let removeWatch: Bool
        let removeUISupportedDevices: Bool
        let enableFileSharing: Bool
        let entitlements: String?
        let zipLevel: Int
        let temporaryDirectory: String?
    }

    public static func sign(_ request: Request) throws {
        let source = URL(fileURLWithPath: request.input)
        let profileData = try read(URL(fileURLWithPath: request.profile), limit: 4 * 1_048_576)
        let intermediate = try request.intermediate.map { try read(URL(fileURLWithPath: $0), limit: 8192) }
        let signature = try CodeSignature(pkcs12: request.pkcs12, password: request.password, intermediate: intermediate)
        let override = try request.entitlements.map {
            try AppleAccount.dictionary(read(URL(fileURLWithPath: $0), limit: 1_048_576))
        }
        try sign(source, to: URL(fileURLWithPath: request.output), profileData: profileData, signature: signature,
                 options: Options(bundleID: request.bundleID, displayName: request.displayName, bundleVersion: request.bundleVersion,
                                  removeExtensions: request.removeExtensions, removeWatch: request.removeWatch,
                                  removeUISupportedDevices: request.removeUISupportedDevices,
                                  enableFileSharing: request.enableFileSharing, zipLevel: request.zipLevel),
                 override: override, temporaryDirectory: request.temporaryDirectory.map { URL(fileURLWithPath: $0, isDirectory: true) })
    }

    public struct Options {
        let bundleID: String?
        let displayName: String?
        let bundleVersion: String?
        let removeExtensions: Bool
        let removeWatch: Bool
        let removeUISupportedDevices: Bool
        let enableFileSharing: Bool
        let zipLevel: Int

        public init(bundleID: String?, displayName: String? = nil, bundleVersion: String? = nil,
                    removeExtensions: Bool = true, removeWatch: Bool = true, removeUISupportedDevices: Bool = true,
                    enableFileSharing: Bool = false, zipLevel: Int = 6) {
            self.bundleID = bundleID
            self.displayName = displayName
            self.bundleVersion = bundleVersion
            self.removeExtensions = removeExtensions
            self.removeWatch = removeWatch
            self.removeUISupportedDevices = removeUISupportedDevices
            self.enableFileSharing = enableFileSharing
            self.zipLevel = zipLevel
        }
    }

    public static func sign(_ source: URL, to output: URL, assets: AppleProvisioning.Assets,
                            intermediate: Data, options: Options, temporaryDirectory: URL,
                            progress: ((Step) -> Void)? = nil) throws {
        progress?(.checkingSignature)
        let signature = try CodeSignature(material: assets.material, intermediate: intermediate)
        try sign(source, to: output, profileData: assets.profile, signature: signature, options: options,
                 override: nil, temporaryDirectory: temporaryDirectory, progress: progress)
    }

    private static func sign(_ source: URL, to output: URL, profileData: Data, signature: CodeSignature,
                             options: Options, override: [String: Any]?, temporaryDirectory: URL?,
                             progress: ((Step) -> Void)? = nil) throws {
        let preview = try IPAInspection.preview(source) { progress?(.readingSource($0)) }
        guard preview.encrypted != true else {
            throw EngineFailure("[E_IPA_ENCRYPTED] IPA bị mã hóa FairPlay, không thể ký lại.")
        }
        progress?(.checkingProfile)
        let profile = try IPAInspection.verifiedProfile(profileData)
        guard let expiry = profile["ExpirationDate"] as? Date, expiry > Date(),
              (profile["DeveloperCertificates"] as? [Data])?.contains(SecCertificateCopyData(signature.certificate) as Data) == true,
              let standard = profile["Entitlements"] as? [String: Any],
              let team = (profile["TeamIdentifier"] as? [String])?.first ?? standard["com.apple.developer.team-identifier"] as? String,
              !team.isEmpty else { throw invalidProfile }

        let files = FileManager.default
        let parent = temporaryDirectory ?? files.temporaryDirectory
        let folder = parent.appendingPathComponent("MacLoadly-sign-" + UUID().uuidString, isDirectory: true)
        try files.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? files.removeItem(at: folder) }
        let app = try IPAInspection.extractApp(from: source, to: folder) { progress?(.extractingIPA($0)) }
        progress?(.configuringBundle)
        let infoURL = app.appendingPathComponent("Info.plist")
        var info = try AppleAccount.dictionary(read(infoURL, limit: 2 * 1_048_576))
        guard let previous = info["CFBundleIdentifier"] as? String, !previous.isEmpty else { throw invalidBundle }
        let bundle = options.bundleID.flatMap { $0.isEmpty ? nil : $0 } ?? previous
        info["CFBundleIdentifier"] = bundle
        if let name = options.displayName, !name.isEmpty {
            info["CFBundleName"] = name
            info["CFBundleDisplayName"] = name
            try updateLocalizedName(name, in: app)
        }
        if let version = options.bundleVersion, !version.isEmpty {
            info["CFBundleVersion"] = version
            info["CFBundleShortVersionString"] = version
        }
        if options.enableFileSharing {
            info["UISupportsDocumentBrowser"] = true
            info["UIFileSharingEnabled"] = true
        }
        if options.removeUISupportedDevices { info.removeValue(forKey: "UISupportedDevices") }
        if options.removeExtensions { try remove(["PlugIns", "Extensions"], from: app) }
        if options.removeWatch { try remove(["Watch", "WatchKit", "com.apple.WatchPlaceholder"], from: app) }
        try write(info, to: infoURL)
        progress?(.embeddingProfile)
        try replaceProfile(profileData, in: app)
        progress?(.preparingEntitlements)
        let entitlements = try personalized(override ?? standard, authorizedBy: standard, bundle: bundle, team: team)
        var signedComponents = 0
        try signBundle(app, information: info, signature: signature, team: team, entitlements: entitlements,
                       profile: profileData, profileEntitlements: standard, main: (previous, bundle),
                       signedComponents: &signedComponents, isMainApp: true, progress: progress)
        progress?(.packagingIPA)
        try zip(folder, to: output, level: options.zipLevel, progress: progress)
    }

    private static func signBundle(_ bundle: URL, information: [String: Any], signature: CodeSignature, team: String,
                                   entitlements: [String: Any]?, profile: Data, profileEntitlements: [String: Any],
                                   main: (previous: String, new: String), signedComponents: inout Int,
                                   isMainApp: Bool = false, progress: ((Step) -> Void)?) throws {
        guard let executable = information["CFBundleExecutable"] as? String, !executable.isEmpty,
              executable != ".", executable != "..", !executable.contains("/") else { throw invalidBundle }
        let resolvedBundle = bundle.resolvingSymlinksInPath()
        let actual = resolvedBundle.appendingPathComponent(executable).resolvingSymlinksInPath()
        guard actual.path.hasPrefix(resolvedBundle.path + "/"), try isMachO(actual) else { throw invalidBundle }

        try remove(["_CodeSignature", "CodeResources", "SC_Info"], from: bundle)
        if isMainApp { progress?(.signingComponents) }
        try signChildren(of: bundle, except: actual, signature: signature, team: team, profile: profile,
                         profileEntitlements: profileEntitlements, main: main, signedComponents: &signedComponents,
                         progress: progress)
        if isMainApp {
            progress?(.signingApp)
            try signature.sign(bundle, team: team, entitlements: entitlements)
        } else {
            try signComponent(bundle, signature: signature, team: team, entitlements: entitlements,
                              signedComponents: &signedComponents, progress: progress)
        }
    }

    private static func signChildren(of folder: URL, except executable: URL, signature: CodeSignature, team: String,
                                     profile: Data, profileEntitlements: [String: Any],
                                     main: (previous: String, new: String), signedComponents: inout Int,
                                     progress: ((Step) -> Void)?) throws {
        for item in try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: [
            .isDirectoryKey, .isSymbolicLinkKey, .isRegularFileKey
        ]) {
            let values = try item.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey, .isRegularFileKey])
            if values.isSymbolicLink == true || (item.lastPathComponent == executable.lastPathComponent
                && item.resolvingSymlinksInPath().path == executable.path) {
                continue
            }
            if values.isDirectory == true {
                if let infoURL = infoFile(in: item), var child = try? AppleAccount.dictionary(read(infoURL, limit: 2 * 1_048_576)),
                   child["CFBundleExecutable"] is String {
                    let bundledApp = ["app", "appex"].contains(item.pathExtension.lowercased())
                    var childEntitlements: [String: Any]?
                    if bundledApp, let original = child["CFBundleIdentifier"] as? String {
                        let identifier = original.hasPrefix(main.previous + ".")
                            ? main.new + original.dropFirst(main.previous.count) : original
                        child["CFBundleIdentifier"] = identifier
                        for key in ["WKCompanionAppBundleIdentifier", "WKAppBundleIdentifier"]
                        where child[key] as? String == main.previous {
                            child[key] = main.new
                        }
                        try write(child, to: infoURL)
                        try replaceProfile(profile, in: item)
                        childEntitlements = try personalized(profileEntitlements, authorizedBy: profileEntitlements,
                                                            bundle: identifier, team: team)
                    }
                    try signBundle(item, information: child, signature: signature, team: team, entitlements: childEntitlements,
                                   profile: profile, profileEntitlements: profileEntitlements, main: main,
                                   signedComponents: &signedComponents, progress: progress)
                } else {
                    try signChildren(of: item, except: executable, signature: signature, team: team, profile: profile,
                                     profileEntitlements: profileEntitlements, main: main,
                                     signedComponents: &signedComponents, progress: progress)
                }
            } else if values.isRegularFile == true, try isMachO(item) {
                try signComponent(item, signature: signature, team: team, signedComponents: &signedComponents,
                                  progress: progress)
            }
        }
    }

    private static func signComponent(_ item: URL, signature: CodeSignature, team: String,
                                      entitlements: [String: Any]? = nil, signedComponents: inout Int,
                                      progress: ((Step) -> Void)?) throws {
        if let progress {
            let name = String(item.lastPathComponent.prefix(60)).components(separatedBy: .newlines).joined(separator: " ")
            progress(.signingComponent(name: name, completed: signedComponents))
        }
        try signature.sign(item, team: team, entitlements: entitlements)
        signedComponents += 1
        progress?(.signedComponents(signedComponents))
    }

    private static func infoFile(in bundle: URL) -> URL? {
        guard ["framework", "app", "appex", "bundle", "xpc"].contains(bundle.pathExtension.lowercased()) else { return nil }
        let resolved = bundle.resolvingSymlinksInPath()
        return ["Info.plist", "Resources/Info.plist", "Contents/Info.plist"].map {
            resolved.appendingPathComponent($0).resolvingSymlinksInPath()
        }.first {
            $0.path.hasPrefix(resolved.path + "/") && FileManager.default.isReadableFile(atPath: $0.path)
        }
    }

    private static func personalized(_ requested: [String: Any], authorizedBy profile: [String: Any],
                                      bundle: String, team: String) throws -> [String: Any] {
        guard let granted = profile["application-identifier"] as? String,
              let separator = granted.firstIndex(of: "."), !bundle.contains("*") else { throw invalidProfile }
        let identity = String(granted[...separator]) + bundle
        guard permits(granted, identity) else { throw invalidProfile }
        var result = requested
        result["application-identifier"] = identity
        result["com.apple.developer.team-identifier"] = team
        for key in ["keychain-access-groups", "com.apple.security.application-groups"] {
            if let requested = result[key] as? [String] {
                let granted = profile[key] as? [String] ?? []
                let groups = requested.map { $0.hasSuffix(".*") ? String($0.dropLast()) + bundle : $0 }
                guard groups.allSatisfy({ group in granted.contains { permits($0, group) } }) else { throw invalidProfile }
                result[key] = groups
            }
        }
        return result
    }

    private static func permits(_ granted: String, _ value: String) -> Bool {
        granted == value || (granted.hasSuffix(".*") && value.hasPrefix(granted.dropLast()))
    }

    private static func replaceProfile(_ profile: Data, in bundle: URL) throws {
        try remove(["embedded.mobileprovision"], from: bundle)
        try profile.write(to: bundle.appendingPathComponent("embedded.mobileprovision"), options: [.atomic])
    }

    private static func updateLocalizedName(_ name: String, in bundle: URL) throws {
        for folder in ["zh_CN.lproj", "zh-Hans.lproj"] {
            let file = bundle.appendingPathComponent("\(folder)/InfoPlist.strings").resolvingSymlinksInPath()
            guard file.path.hasPrefix(bundle.path + "/"),
                  var strings = try? AppleAccount.dictionary(read(file, limit: 1_048_576)) else { continue }
            strings["CFBundleName"] = name
            strings["CFBundleDisplayName"] = name
            try write(strings, to: file)
        }
    }

    private static func read(_ url: URL, limit: Int) throws -> Data {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        guard let data = try handle.read(upToCount: limit + 1), data.count <= limit else { throw invalidBundle }
        return data
    }

    private static func write(_ dictionary: [String: Any], to file: URL) throws {
        try PropertyListSerialization.data(fromPropertyList: dictionary, format: .xml, options: 0)
            .write(to: file, options: [.atomic])
    }

    private static func remove(_ items: [String], from folder: URL) throws {
        for item in items {
            do { try FileManager.default.removeItem(at: folder.appendingPathComponent(item)) }
            catch let error as CocoaError where error.code == .fileNoSuchFile {}
        }
    }

    private static func isMachO(_ url: URL) throws -> Bool {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        guard let bytes = try handle.read(upToCount: 8), bytes.count == 8 else { return false }
        let magic = bytes.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        if [0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE].contains(magic) { return true }
        // CAFEBABE also identifies Java classes; a fat Mach-O has a small slice count.
        let swapped = [0xBEBAFECA, 0xBFBAFECA].contains(magic)
        guard swapped || [0xCAFEBABE, 0xCAFEBABF].contains(magic) else { return false }
        let count = bytes.suffix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        return (1...64).contains(swapped ? count.byteSwapped : count)
    }

    private static func zip(_ root: URL, to output: URL, level: Int, progress: ((Step) -> Void)?) throws {
        let temporary = output.deletingLastPathComponent().appendingPathComponent(".MacLoadly-\(UUID().uuidString).zip")
        defer { try? FileManager.default.removeItem(at: temporary) }
        let zip = Process()
        zip.executableURL = URL(fileURLWithPath: "/usr/bin/zip")
        zip.arguments = [progress == nil ? "-q" : "-dc", "-r", "-y", "-\(min(max(level, 0), 9))", temporary.path, "Payload"]
        zip.currentDirectoryURL = root
        zip.environment = [:]
        let pipe = progress.map { _ in Pipe() }
        if let pipe { zip.standardOutput = pipe } else { zip.standardOutput = FileHandle.nullDevice }
        zip.standardError = FileHandle.nullDevice
        try zip.run()
        if let pipe, let progress {
            try? pipe.fileHandleForWriting.close()
            let reader = pipe.fileHandleForReading
            var lines = CommandOutputLines()
            var lastPercent = -1
            while let bytes = try? reader.read(upToCount: 16 * 1024), !bytes.isEmpty {
                lines.consume(bytes) { line in
                    guard let counts = zipCounts(in: line) else { return }
                    let percent = Int(100 * Double(counts.completed) / Double(counts.total))
                    guard percent > lastPercent else { return }
                    lastPercent = percent
                    progress(.packagingEntries(completed: counts.completed, total: counts.total))
                }
            }
            try? reader.close()
        }
        zip.waitUntilExit()
        guard zip.terminationStatus == 0 else { throw invalidOutput }
        progress?(.finalizingIPA)
        guard rename(temporary.path, output.path) == 0 else { throw invalidOutput }
    }

    private static let zipCounter = try? NSRegularExpression(pattern: #"^\s*([0-9]+)\s*/\s*([0-9]+)\s+adding:"#)

    private static func zipCounts(in line: String) -> (completed: Int, total: Int)? {
        guard let match = zipCounter?.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)),
              let completedRange = Range(match.range(at: 1), in: line),
              let remainingRange = Range(match.range(at: 2), in: line),
              let completed = Int(line[completedRange]), let remaining = Int(line[remainingRange]) else { return nil }
        let (total, overflow) = completed.addingReportingOverflow(remaining)
        guard !overflow, total > 0 else { return nil }
        return (completed, total)
    }

    private static let invalidProfile = EngineFailure("[E_SIGN_PROFILE] Provisioning profile không khớp Bundle ID, team hoặc chứng chỉ ký.")
    private static let invalidBundle = EngineFailure("[E_SIGN_BUNDLE] Không đọc được cấu trúc app để ký IPA.")
    private static let invalidOutput = EngineFailure("[E_SIGN] Không tạo được file IPA đã ký.")
}
