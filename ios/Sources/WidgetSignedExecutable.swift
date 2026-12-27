#if IPA_WATCH_WIDGET_SIGNING
import Foundation

// Read the pre-existing XML entitlement slot without executing the input binary.
// All slices must agree; encrypted code and DER-only entitlements are rejected.
enum WidgetSignedExecutable {
    enum Failure: Error { case malformed, unsupported, encrypted, entitlementMismatch }
    static func read(_ url: URL) throws -> [String: Any] {
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true,
              let size = values.fileSize, (32...(512 * 1024 * 1024)).contains(size) else { throw Failure.malformed }
        let file = try Data(contentsOf: url, options: .mappedIfSafe)
        guard file.count == size else { throw Failure.malformed }
        func u32(_ o: Int, _ little: Bool) throws -> UInt32 {
            guard o >= 0, o <= file.count - 4 else { throw Failure.malformed }
            let d = (0..<4).map { UInt32(file[o+$0]) }
            return little ? d[0] | d[1]<<8 | d[2]<<16 | d[3]<<24 : d[0]<<24 | d[1]<<16 | d[2]<<8 | d[3]
        }
        func slice(_ initial: Int, _ size: Int) throws -> [String: Any] {
            guard initial >= 0, size >= 32, initial <= file.count - size else { throw Failure.malformed }
            let end = initial + size
            guard try u32(initial, true) == 0xfeedfacf, try u32(initial+4, true) == 0x0100000c,
                  try u32(initial+12, true) == 2 else { throw Failure.unsupported }
            let commands = Int(try u32(initial+16, true))
            let length = Int(try u32(initial+20, true))
            guard commands <= 4096, length <= size-32 else { throw Failure.malformed }
            let commandsEnd = initial + 32 + length
            var pos = initial + 32
            var region: (Int, Int)?
            for _ in 0..<commands {
                guard pos <= commandsEnd - 8 else { throw Failure.malformed }
                let kind = try u32(pos, true)
                let span = Int(try u32(pos+4, true))
                guard span >= 8, span <= commandsEnd - pos else { throw Failure.malformed }
                if kind == 0x21 || kind == 0x2c {
                    guard span >= 20 else { throw Failure.malformed }
                    if try u32(pos+16, true) != 0 { throw Failure.encrypted }
                } else if kind == 0x1d {
                    guard span >= 16, region == nil else { throw Failure.malformed }
                    let start = Int(try u32(pos+8, true))
                    let count = Int(try u32(pos+12, true))
                    guard start >= 32+length, count >= 12, start <= size-count else { throw Failure.malformed }
                    region = (initial+start, count)
                }
                pos += span
            }
            guard pos == commandsEnd else { throw Failure.malformed }
            guard let (blob, available) = region else { return [:] }
            guard blob <= end - available, try u32(blob, false) == 0xfade0cc0 else { throw Failure.malformed }
            let bytes = Int(try u32(blob+4, false))
            let slots = Int(try u32(blob+8, false))
            guard (12...available).contains(bytes), slots <= 64, slots <= (bytes-12)/8 else { throw Failure.malformed }
            var xml: [String: Any]?
            var hasDER = false
            for i in 0..<slots {
                let index = blob+12+i*8
                let type = try u32(index, false)
                let off = Int(try u32(index+4, false))
                guard off >= 12+8*slots, off <= bytes-8 else { throw Failure.malformed }
                let len = Int(try u32(blob+off+4, false))
                guard len >= 8, len <= bytes-off else { throw Failure.malformed }
                if type == 7 { hasDER = true }
                if type == 5 {
                    guard xml == nil, len <= 262_144, try u32(blob+off, false) == 0xfade7171 else { throw Failure.malformed }
                    let data = file.subdata(in: (blob+off+8)..<(blob+off+len))
                    guard let plist = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
                        throw Failure.malformed
                    }
                    xml = plist
                }
            }
            if hasDER && xml == nil { throw Failure.unsupported }
            return xml ?? [:]
        }

        let magic = try u32(0, false)
        if magic != 0xcafebabe { return try slice(0, file.count) }
        let slices = Int(try u32(4, false))
        guard (1...8).contains(slices), file.count >= 8 + 20*slices else { throw Failure.malformed }
        var accumulated: [String: Any]?
        var previousEnd = 8+20*slices
        for i in 0..<slices {
            let pos = 8+i*20
            guard try u32(pos, false) == 0x0100000c else { throw Failure.unsupported }
            let offset = Int(try u32(pos+8, false))
            let length = Int(try u32(pos+12, false))
            guard offset >= previousEnd, length <= file.count-offset else { throw Failure.malformed }
            previousEnd = offset+length
            let current = try slice(offset, length)
            if let prior = accumulated, !NSDictionary(dictionary: prior).isEqual(to: current) { throw Failure.entitlementMismatch }
            accumulated = current
        }
        return accumulated ?? [:]
    }
}
#endif
