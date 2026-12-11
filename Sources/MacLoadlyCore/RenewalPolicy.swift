import Foundation

public enum RenewalPolicy {
    public struct Record: Decodable, Sendable {
        let udid: String
        let enabled: Bool?
        let retry_after: String?
        let expires_at: String?
    }

    private static let automaticRenewalWindow: TimeInterval = 48 * 60 * 60
    private static let manualRenewalWindow: TimeInterval = 7 * 24 * 60 * 60

    public static func permitsManualRenewal(expiration: Date?, now: Date = Date()) -> Bool {
        guard let expiration else { return true }
        return expiration.timeIntervalSince(now) <= manualRenewalWindow
    }

    public static func isEligible(
        _ record: Record, connected: [String], force: Bool, now: Date = Date()
    ) throws -> Bool {
        guard force || record.enabled != false else { return false }
        guard connected.contains(where: { deviceKey($0) == deviceKey(record.udid) }) else { return false }
        if force { return permitsManualRenewal(expiration: try? date(record.expires_at), now: now) }
        if let retry = try date(record.retry_after), now < retry { return false }
        guard let expiry = try date(record.expires_at) else { return false }
        return expiry.timeIntervalSince(now) < automaticRenewalWindow
    }

    public static func checkExpiration(old: String?, new: String?, now: Date = Date()) throws {
        let previous = try date(old)
        guard let expiry = try date(new), expiry > now else { throw PolicyError.expired }
        if let previous, expiry <= previous { throw PolicyError.unchanged }
    }

    public static func retryAfter(failures: Int, now: Date = Date()) -> String {
        let exponent = min(max(failures, 1) - 1, 6)
        let seconds = TimeInterval(5 * (1 << exponent) * 60)
        return Date.ISO8601FormatStyle(includingFractionalSeconds: true).format(now.addingTimeInterval(seconds))
    }

    public static func date(_ value: String?) throws -> Date? {
        guard let value, !value.isEmpty else { return nil }
        var timestamp = value.replacingOccurrences(of: " ", with: "T")
        if timestamp.count == 10 { timestamp += "T00:00:00" }
        let time = timestamp.dropFirst(10)
        if !timestamp.hasSuffix("Z"), !time.contains("+"), !time.contains("-") { timestamp += "Z" }
        if let date = try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(timestamp) { return date }
        if let date = try? Date.ISO8601FormatStyle().parse(timestamp) { return date }
        throw PolicyError.invalidDate
    }

    public static func deviceKey(_ udid: String) -> String {
        udid.replacingOccurrences(of: "-", with: "").lowercased()
    }

    private enum PolicyError: LocalizedError {
        case invalidDate, expired, unchanged

        var errorDescription: String? {
            switch self {
            case .invalidDate: return "Thời gian gia hạn lưu trong thư viện không hợp lệ."
            case .expired: return "Provisioning profile không có thời hạn hợp lệ."
            case .unchanged: return "Apple chưa cấp profile có thời hạn muộn hơn. Sẽ thử lại sau."
            }
        }
    }
}
