//
//  ReferrerScan.swift
//  OBAKitTests
//
//  Copyright © Open Transit Software Foundation
//  This source code is licensed under the Apache 2.0 license found in the
//  LICENSE file in the root directory of this source tree.
//

// swiftlint:disable cyclomatic_complexity function_body_length

import Foundation
import ObjectiveC

// MARK: - DIAGNOSTIC (#2483)

/// Finds what keeps an object alive, the way `leaks --traceTree` does: it scans every writable
/// page of this process for words equal to the object's address, places each hit in the live
/// malloc block that contains it, then repeats for those blocks. `leaks` can't attach to a
/// simulator process on CI, so this runs inside the test.
///
/// Addresses are kept bit-flipped (`~address`) everywhere in Swift collections, and the raw values
/// only live in `vm_allocate`d buffers the scan skips, so the scan doesn't find itself.
nonisolated enum ReferrerScan {
    struct Hit {
        var target: UInt = 0
        var at: UInt = 0
        var tag: UInt32 = 0
        var blockStart: UInt = 0
        var blockSize: UInt = 0
    }

    private struct Context {
        var hits: UnsafeMutablePointer<Hit>
        var count: Int
    }

    private static let maxHits = 4096
    private static let chunkSize = 1 << 20
    private static let maxPerLevel = 12

    /// Walks up from the object at `~encoded`, `levels` steps, and prints each referrer. Live
    /// objects of a known class are followed first, then Swift tasks, then raw blocks.
    static func trace(encoded: UInt, levels: Int = 4) {
        var frontier = [encoded]
        var seen: Set<UInt> = [encoded]
        let classes = knownClasses()
        for level in 1...levels {
            let started = ContinuousClock.now
            let hits = scan(encodedTargets: frontier)
            print("LEAKDIAG level \(level): \(frontier.count) targets, \(hits.count) hits in \(ContinuousClock.now - started)")
            var offsets: [UInt: [UInt]] = [:]
            var sizes: [UInt: UInt] = [:]
            var order: [UInt] = []
            var free = 0
            var tagCounts: [UInt32: Int] = [:]
            for hit in hits {
                if hit.blockStart == 0 {
                    // Inside a malloc region but not in a live block: stale bytes, not a reference.
                    if isMallocTag(hit.tag) {
                        free += 1
                    } else if hit.tag == 30 {
                        tagCounts[30, default: 0] += 1  // VM_MEMORY_STACK: thread stacks, often stale
                    } else {
                        // Globals resolve to a symbol; print those, and only a few unnamed ones.
                        tagCounts[hit.tag, default: 0] += 1
                        let name = symbol(encoded: hit.at)
                        if !name.isEmpty || tagCounts[hit.tag, default: 0] <= 5 {
                            print("LEAKDIAG   \(hex(hit.target)) <- \(hex(hit.at)) region tag \(hit.tag) \(name)")
                        }
                    }
                    continue
                }
                if hit.blockStart == hit.target { continue }
                if offsets[hit.blockStart] == nil { order.append(hit.blockStart) }
                offsets[hit.blockStart, default: []].append((~hit.at) - (~hit.blockStart))
                sizes[hit.blockStart] = ~hit.blockSize
            }
            print("LEAKDIAG   not in live blocks: \(free) in freed malloc memory, by region tag \(tagCounts)")

            let described = order.map { block in (block, describe(encodedBlock: block, classes: classes)) }
                .sorted { $0.1.rank < $1.1.rank }
            var perName: [String: Int] = [:]
            for (block, info) in described {
                perName[info.name, default: 0] += 1
                guard perName[info.name, default: 0] <= 3 else { continue }
                let symbols = info.rank < 2 ? " symbols \(codeSymbols(encodedBlock: block, size: sizes[block] ?? 0))" : ""
                print("LEAKDIAG   <- block \(hex(block)) size \(sizes[block] ?? 0) at \(offsets[block] ?? []) \(info.name)\(symbols)")
            }
            for (name, count) in perName where count > 3 {
                print("LEAKDIAG   ... and \(count - 3) more blocks of \(name)")
            }
            let next = described.map(\.0).filter { seen.insert($0).inserted }.prefix(maxPerLevel)
            if next.isEmpty { break }
            frontier = Array(next)
        }
    }

    /// Every word in writable memory equal to one of the targets, placed in its live malloc
    /// block. Results come back bit-flipped, so `blockStart == 0` means not in a live block.
    @_optimize(speed)
    private static func scan(encodedTargets: [UInt]) -> [Hit] {
        let task = mach_task_self_
        let targetBytes = encodedTargets.count * MemoryLayout<UInt>.stride
        let hitBytes = maxHits * MemoryLayout<Hit>.stride
        let targetRaw = vmAllocate(targetBytes)
        let hitRaw = vmAllocate(hitBytes)
        let chunk = vmAllocate(chunkSize)
        let contextRaw = vmAllocate(MemoryLayout<Context>.stride)
        defer {
            vmDeallocate(targetRaw, targetBytes)
            vmDeallocate(hitRaw, hitBytes)
            vmDeallocate(chunk, chunkSize)
            vmDeallocate(contextRaw, MemoryLayout<Context>.stride)
        }
        let targets = targetRaw.bindMemory(to: UInt.self, capacity: encodedTargets.count)
        let targetCount = encodedTargets.count
        for index in 0..<targetCount { targets[index] = ~encodedTargets[index] }
        var lowest = UInt.max
        var highest: UInt = 0
        for index in 0..<targetCount {
            lowest = min(lowest, targets[index])
            highest = max(highest, targets[index])
        }
        let hits = hitRaw.bindMemory(to: Hit.self, capacity: maxHits)
        var count = 0

        let skipped: [(UInt, Int)] = [
            (UInt(bitPattern: targetRaw), targetBytes), (UInt(bitPattern: hitRaw), hitBytes),
            (UInt(bitPattern: chunk), chunkSize), (UInt(bitPattern: contextRaw), MemoryLayout<Context>.stride)
        ]
        var address: vm_address_t = 0
        var depth: natural_t = 0
        while count < maxHits {
            var size: vm_size_t = 0
            var info = vm_region_submap_info_data_64_t()
            var infoCount = mach_msg_type_number_t(MemoryLayout<vm_region_submap_info_data_64_t>.size / MemoryLayout<natural_t>.size)
            let result = withUnsafeMutablePointer(to: &info) {
                $0.withMemoryRebound(to: Int32.self, capacity: Int(infoCount)) {
                    vm_region_recurse_64(task, &address, &size, &depth, $0, &infoCount)
                }
            }
            if result != KERN_SUCCESS { break }
            if info.is_submap != 0 {
                depth += 1
                continue
            }
            let regionStart = UInt(address)
            address += size
            let readWrite = VM_PROT_READ | VM_PROT_WRITE
            guard info.protection & readWrite == readWrite, size <= 1 << 30 else { continue }
            if skipped.contains(where: { $0.0 >= regionStart && $0.0 < regionStart + UInt(size) }) { continue }
            var offset: UInt = 0
            while offset < UInt(size), count < maxHits {
                let length = min(UInt(chunkSize), UInt(size) - offset)
                var copied: vm_size_t = 0
                let read = vm_read_overwrite(task, vm_address_t(regionStart + offset), vm_size_t(length),
                                             vm_address_t(UInt(bitPattern: chunk)), &copied)
                if read == KERN_SUCCESS {
                    let words = chunk.bindMemory(to: UInt.self, capacity: Int(copied) / 8)
                    for index in 0..<(Int(copied) / 8) {
                        let value = words[index]
                        if value < lowest || value > highest { continue }
                        for target in 0..<targetCount where targets[target] == value && count < maxHits {
                            hits[count] = Hit(target: value, at: regionStart + offset + UInt(index * 8),
                                              tag: info.user_tag, blockStart: ~UInt(0), blockSize: 0)
                            count += 1
                        }
                    }
                }
                offset += length
            }
        }

        // Sort by address (insertion sort: nothing may allocate while the zones are locked below,
        // and sorting first keeps raw addresses out of any scratch buffer).
        if count > 1 {
            for index in 1..<count {
                let hit = hits[index]
                var slot = index
                while slot > 0, hits[slot - 1].at > hit.at {
                    hits[slot] = hits[slot - 1]
                    slot -= 1
                }
                hits[slot] = hit
            }
        }
        locateBlocks(hits: hits, count: count, contextRaw: contextRaw)

        var results: [Hit] = []
        results.reserveCapacity(count)
        for index in 0..<count {
            let hit = hits[index]
            results.append(Hit(target: ~hit.target, at: ~hit.at, tag: hit.tag,
                               blockStart: ~hit.blockStart, blockSize: ~hit.blockSize))
        }
        return results
    }

    /// Fills in `blockStart`/`blockSize` for hits that sit in a live malloc block. The zones stay
    /// locked during the walk, so the recorder only touches the preallocated buffers.
    @_optimize(speed)
    private static func locateBlocks(hits: UnsafeMutablePointer<Hit>, count: Int, contextRaw: UnsafeMutableRawPointer) {
        guard count > 0 else { return }
        let task = mach_task_self_
        let context = contextRaw.bindMemory(to: Context.self, capacity: 1)
        context.initialize(to: Context(hits: hits, count: count))
        var zoneAddresses: UnsafeMutablePointer<vm_address_t>?
        var zoneCount: UInt32 = 0
        guard malloc_get_all_zones(task, referrerScanRead, &zoneAddresses, &zoneCount) == KERN_SUCCESS, let zoneAddresses else { return }
        // Plain loops over the raw zone list: even iterating a Swift array can allocate in a debug
        // build, which deadlocks once the zones are locked.
        let total = Int(zoneCount)
        var index = 0
        while index < total {
            if let zone = UnsafeMutablePointer<malloc_zone_t>(bitPattern: UInt(zoneAddresses[index])),
               zone.pointee.introspect != nil {
                zone.pointee.introspect.pointee.force_lock(zone)
            }
            index += 1
        }
        index = 0
        while index < total {
            if let zone = UnsafeMutablePointer<malloc_zone_t>(bitPattern: UInt(zoneAddresses[index])),
               zone.pointee.introspect != nil {
                _ = zone.pointee.introspect.pointee.enumerator(task, contextRaw, UInt32(MALLOC_PTR_IN_USE_RANGE_TYPE),
                                                              vm_address_t(UInt(bitPattern: zone)), referrerScanRead, referrerScanRecord)
            }
            index += 1
        }
        index = 0
        while index < total {
            if let zone = UnsafeMutablePointer<malloc_zone_t>(bitPattern: UInt(zoneAddresses[index])),
               zone.pointee.introspect != nil {
                zone.pointee.introspect.pointee.force_unlock(zone)
            }
            index += 1
        }
    }

    private static func knownClasses() -> [UInt: String] {
        var count: UInt32 = 0
        guard let list = objc_copyClassList(&count) else { return [:] }
        // Raw words and `class_getName` only: treating each entry as `AnyClass` messages classes
        // that don't implement NSObject's methods.
        let raw = UnsafeRawPointer(list)
        var classes: [UInt: String] = [:]
        for index in 0..<Int(count) {
            let word = raw.load(fromByteOffset: index * MemoryLayout<UInt>.stride, as: UInt.self)
            classes[word] = String(cString: class_getName(unsafeBitCast(word, to: AnyClass.self)))
        }
        free(UnsafeMutableRawPointer(mutating: raw))
        return classes
    }

    /// The block's class if its first word is a known class; else the symbol its first word
    /// points at (Swift task slabs and task objects show up this way). Lower rank is followed first.
    private static func describe(encodedBlock: UInt, classes: [UInt: String]) -> (name: String, rank: Int) {
        guard let words = UnsafePointer<UInt>(bitPattern: ~encodedBlock) else { return ("?", 3) }
        let maskSymbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "objc_debug_isa_class_mask")
        let mask = maskSymbol?.load(as: UInt.self) ?? UInt.max
        let isa = words[0] & mask
        if let name = classes[isa] { return (name, 0) }
        var info = Dl_info()
        if dladdr(UnsafeRawPointer(bitPattern: isa), &info) != 0, let name = info.dli_sname {
            let symbol = String(cString: name)
            return ("isa \(symbol)", symbol.lowercased().contains("task") ? 1 : 2)
        }
        return ("raw block", 2)
    }

    /// Names of code and metadata the block's first words point at, such as a task's resume
    /// function or a closure's context type.
    private static func codeSymbols(encodedBlock: UInt, size: UInt) -> [String] {
        guard let words = UnsafePointer<UInt>(bitPattern: ~encodedBlock) else { return [] }
        var names: [String] = []
        for index in 0..<Int(min(size, 512) / 8) {
            var info = Dl_info()
            let word = words[index] & 0x0000_7fff_ffff_ffff
            guard word > 0x1_0000_0000, dladdr(UnsafeRawPointer(bitPattern: word), &info) != 0,
                  let name = info.dli_sname else { continue }
            let symbol = String(cString: name)
            if !names.contains(symbol) { names.append(symbol) }
            if names.count == 8 { break }
        }
        return names
    }

    private static func symbol(encoded: UInt) -> String {
        var info = Dl_info()
        guard dladdr(UnsafeRawPointer(bitPattern: ~encoded), &info) != 0 else { return "" }
        let image = info.dli_fname.map { String(cString: $0).split(separator: "/").last.map(String.init) ?? "" } ?? ""
        let name = info.dli_sname.map { String(cString: $0) } ?? "?"
        return "\(image) \(name)"
    }

    /// VM_MEMORY_MALLOC (1) through VM_MEMORY_MALLOC_MEDIUM (12).
    private static func isMallocTag(_ tag: UInt32) -> Bool { (1...12).contains(tag) }

    private static func hex(_ encoded: UInt) -> String { "0x" + String(~encoded, radix: 16) }

    private static func vmAllocate(_ size: Int) -> UnsafeMutableRawPointer {
        var address: vm_address_t = 0
        let result = vm_allocate(mach_task_self_, &address, vm_size_t(size), VM_FLAGS_ANYWHERE)
        precondition(result == KERN_SUCCESS)
        return UnsafeMutableRawPointer(bitPattern: UInt(address))!
    }

    private static func vmDeallocate(_ pointer: UnsafeMutableRawPointer, _ size: Int) {
        vm_deallocate(mach_task_self_, vm_address_t(UInt(bitPattern: pointer)), vm_size_t(size))
    }
}

/// In-process `memory_reader_t` for the malloc zone walk: the memory is already ours.
private nonisolated func referrerScanRead(
    _ task: task_t, _ address: vm_address_t, _ size: vm_size_t, _ out: UnsafeMutablePointer<UnsafeMutableRawPointer?>?
) -> kern_return_t {
    out?.pointee = UnsafeMutableRawPointer(bitPattern: UInt(address))
    return KERN_SUCCESS
}

/// `vm_range_recorder_t` for the malloc zone walk: marks hits that fall inside each live block.
/// Runs with the zones locked, so it only touches the preallocated hit buffer.
@_optimize(speed)
private nonisolated func referrerScanRecord(
    _ task: task_t, _ rawContext: UnsafeMutableRawPointer?, _ type: UInt32,
    _ ranges: UnsafeMutablePointer<vm_range_t>?, _ rangeCount: UInt32
) {
    guard let rawContext, let ranges else { return }
    let hits = rawContext.load(as: UnsafeMutablePointer<ReferrerScan.Hit>.self)
    let count = rawContext.load(fromByteOffset: MemoryLayout<UnsafeMutablePointer<ReferrerScan.Hit>>.stride, as: Int.self)
    var rangeIndex = 0
    while rangeIndex < Int(rangeCount) {
        defer { rangeIndex += 1 }
        let start = UInt(ranges[rangeIndex].address)
        let end = start + UInt(ranges[rangeIndex].size)
        var low = 0
        var high = count
        while low < high {
            let middle = (low + high) / 2
            if hits[middle].at < start { low = middle + 1 } else { high = middle }
        }
        while low < count, hits[low].at < end {
            hits[low].blockStart = start
            hits[low].blockSize = end - start
            low += 1
        }
    }
}

// swiftlint:enable cyclomatic_complexity function_body_length
