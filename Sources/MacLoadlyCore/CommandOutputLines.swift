import Foundation

struct CommandOutputLines {
    private var partialLine = Data()
    private var discardingLine = false
    private let maximumLineBytes = 4096

    mutating func consume(_ bytes: Data, report: (String) -> Void) {
        partialLine.append(bytes)
        let lines = partialLine.split(separator: 0x0A, omittingEmptySubsequences: false)
        for line in lines.dropLast() {
            if !discardingLine && line.count <= maximumLineBytes {
                report(String(decoding: line, as: UTF8.self))
            }
            discardingLine = false
        }
        let remainder = lines.last ?? Data()
        if discardingLine || remainder.count > maximumLineBytes {
            discardingLine = true
            partialLine = Data()
        } else {
            partialLine = Data(remainder)
        }
    }
}
