import CryptoKit
import Foundation
import Security

public enum CertificateReview {
    public struct Command: Decodable, Sendable {
        let email: String
        let team: String
        let records: Data
        let selection: Selection?
    }

    public struct Selection: Decodable, Sendable {
        let email: String?
        let team: String?
        let serial: String?
        let fingerprint: String?
    }

    public struct Row: Encodable, Sendable {
        let serial: String
        let name: String
        let expires: String
        let fingerprint: String
    }

    public struct Result: Encodable, Sendable {
        let email: String
        let team: String
        let certificates: [Row]
        let revokeSerial: String?
    }

    public static func review(_ command: Command) throws -> Result {
        guard !command.email.isEmpty, !command.team.isEmpty else { throw Failure.team }
        if let selection = command.selection, selection.email != command.email || selection.team != command.team {
            throw Failure.teamChanged
        }
        guard let records = try PropertyListSerialization.propertyList(from: command.records, format: nil) as? [Any] else {
            throw Failure.invalid
        }
        var rows = records.compactMap { value in
            (value as? [String: Any]).flatMap(row)
        }
        var revokeSerial: String?
        if let selection = command.selection {
            let matches = rows.indices.filter { rows[$0].serial == selection.serial }
            guard matches.count == 1, let index = matches.first,
                  rows[index].fingerprint == selection.fingerprint else { throw Failure.certificateChanged }
            revokeSerial = rows.remove(at: index).serial
        }
        return Result(email: command.email, team: command.team, certificates: rows, revokeSerial: revokeSerial)
    }

    private static func row(_ item: [String: Any]) -> Row? {
        guard let serial = item["serialNumber"] as? String, !serial.isEmpty, let der = certificateData(item),
              let certificate = SecCertificateCreateWithData(nil, der as CFData),
              let expiry = expiration(certificate) else { return nil }
        var commonName: CFString?
        if SecCertificateCopyCommonName(certificate, &commonName) != errSecSuccess { commonName = nil }
        let machine = item["machineName"] as? String
        let name = machine.flatMap { $0.isEmpty ? nil : $0 } ?? (commonName as String?) ?? "Apple Development"
        let displayName = name.caseInsensitiveCompare("EmLoad") == .orderedSame ? AppleProvisioning.machineName : name
        let fingerprint = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        return Row(serial: serial, name: displayName, expires: ISO8601DateFormatter().string(from: expiry), fingerprint: fingerprint)
    }

    static func certificateData(_ item: [String: Any]) -> Data? {
        for key in ["certContent", "certificateContent", "certificate"] {
            if let data = item[key] as? Data, !data.isEmpty { return data }
            if let nested = item[key] as? [String: Any] {
                for key in ["certContent", "certificateContent"] {
                    if let data = nested[key] as? Data, !data.isEmpty { return data }
                }
            }
        }
        return nil
    }

    static func expiration(_ certificate: SecCertificate) -> Date? {
        if #available(macOS 15.0, *) {
            if let date = SecCertificateCopyNotValidAfterDate(certificate) { return date as Date }
        }
        return validityDate(certificate, key: kSecOIDX509V1ValidityNotAfter as String)
    }

    static func beginning(_ certificate: SecCertificate) -> Date? {
        if #available(macOS 15.0, *) {
            if let date = SecCertificateCopyNotValidBeforeDate(certificate) { return date as Date }
        }
        return validityDate(certificate, key: kSecOIDX509V1ValidityNotBefore as String)
    }

    private static func validityDate(_ certificate: SecCertificate, key: String) -> Date? {
        guard let values = SecCertificateCopyValues(certificate, [key] as CFArray, nil) as? [String: Any],
              let entry = values[key] as? [String: Any],
              let value = entry[kSecPropertyKeyValue as String] else { return nil }
        if let date = value as? Date { return date }
        return (value as? NSNumber).map { Date(timeIntervalSinceReferenceDate: $0.doubleValue) }
    }

    private enum Failure: LocalizedError {
        case team, teamChanged, certificateChanged, invalid

        var errorDescription: String? {
            switch self {
            case .team:
                return "[E_CERT_TEAM] Không tìm thấy tài khoản hoặc team phát triển."
            case .teamChanged:
                return "[E_CERT_CHANGED] Tài khoản hoặc team đã thay đổi. Hãy tải lại danh sách."
            case .certificateChanged:
                return "[E_CERT_CHANGED] Chứng chỉ đã thay đổi hoặc không còn trong danh sách. Hãy tải lại."
            case .invalid:
                return "[E_CERT_LIST] Danh sách chứng chỉ từ Apple không hợp lệ."
            }
        }
    }
}
