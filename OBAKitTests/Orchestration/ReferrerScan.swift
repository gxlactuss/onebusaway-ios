//
//  ReferrerScan.swift
//  OBAKitTests
//
//  Copyright © Open Transit Software Foundation
//  This source code is licensed under the Apache 2.0 license found in the
//  LICENSE file in the root directory of this source tree.
//

// swiftlint:disable cyclomatic_complexity function_body_length large_tuple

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

    struct CensusEntry {
        var block: UInt
        var size: UInt
        var classSlot: Int
    }

    struct CensusContext {
        var classes: UnsafeMutablePointer<UInt>
        var classCount: Int
        var mask: UInt
        var out: UnsafeMutablePointer<CensusEntry>
        var count: Int
        var limit: Int
    }

    private static let maxHits = 4096
    private static let chunkSize = 1 << 20
    private static let maxPerLevel = 12

    /// Walks up from the object at `~encoded`, `levels` steps, and prints each referrer. Live
    /// objects of a known class are followed first, then Swift tasks, then raw blocks.
    /// With `classesOnly`, only referrers of a known class are followed, which cuts the noise
    /// from conservative scanning so the walk can go further.
    static func trace(encoded: UInt, levels: Int = 4, classesOnly: Bool = false) {
        var frontier = [encoded]
        var seen: Set<UInt> = [encoded]
        let classes = knownClasses()
        if !classesOnly { census(classes: classes) }
        print("LEAKDIAG trace: \(levels) levels, classesOnly \(classesOnly)")
        let elementClass = classes.first { $0.value == "_TtCV7SwiftUI12PropertyList7Element" }?.key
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
                            print("LEAKDIAG   \(hex(hit.target)) <- \(hex(hit.at)) region tag \(hit.tag) \(regionInfo(encoded: hit.at)) \(name)")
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
            var next: [UInt] = []
            for (block, info) in described where seen.insert(block).inserted {
                if classesOnly && info.rank > 0 { continue }
                guard let elementClass, info.name == "_TtCV7SwiftUI12PropertyList7Element" else {
                    next.append(block)
                    continue
                }
                // Environment entries form long linked lists: jump to the heads in one step.
                let walk = propertyListHeads(from: block, elementClass: elementClass)
                print("LEAKDIAG   PropertyList from \(hex(block)): walked \(walk.walked) of \(walk.live) live elements, \(walk.heads.count) heads \(walk.heads.prefix(8).map(hex))")
                for head in walk.heads where seen.insert(head).inserted || head == block {
                    next.append(head)
                }
            }
            if next.count > maxPerLevel {
                print("LEAKDIAG   only following the first \(maxPerLevel) of \(next.count) blocks")
            }
            if next.isEmpty { break }
            frontier = Array(next.prefix(maxPerLevel))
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
        let context = contextRaw.bindMemory(to: Context.self, capacity: 1)
        context.initialize(to: Context(hits: hits, count: count))
        walkZones(context: contextRaw, census: false)
    }

    /// Runs a recorder (`referrerScanCensus` or `referrerScanRecord`) over every live malloc block, with all zones locked. The recorder may only
    /// touch preallocated memory. Plain loops over the raw zone list: even iterating a Swift array
    /// can allocate in a debug build, which deadlocks once the zones are locked.
    @_optimize(speed)
    private static func walkZones(context: UnsafeMutableRawPointer, census: Bool) {
        let task = mach_task_self_
        var zoneAddresses: UnsafeMutablePointer<vm_address_t>?
        var zoneCount: UInt32 = 0
        guard malloc_get_all_zones(task, referrerScanRead, &zoneAddresses, &zoneCount) == KERN_SUCCESS,
              let zoneAddresses else { return }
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
                let enumerate = zone.pointee.introspect.pointee.enumerator
                let address = vm_address_t(UInt(bitPattern: zone))
                let type = UInt32(MALLOC_PTR_IN_USE_RANGE_TYPE)
                if census {
                    _ = enumerate?(task, context, type, address, referrerScanRead, referrerScanCensus)
                } else {
                    _ = enumerate?(task, context, type, address, referrerScanRead, referrerScanRecord)
                }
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

    /// Live blocks whose class is in `classes` (raw class pointers), up to `limit`: bit-flipped
    /// address, size, and index into `classes`.
    static func liveObjects(of classes: [UInt], limit: Int) -> [(block: UInt, size: UInt, classIndex: Int)] {
        guard !classes.isEmpty else { return [] }
        let sorted = classes.enumerated().sorted { $0.element < $1.element }
        let classBytes = sorted.count * MemoryLayout<UInt>.stride
        let indexBytes = sorted.count * MemoryLayout<Int>.stride
        let outBytes = limit * MemoryLayout<CensusEntry>.stride
        let classRaw = vmAllocate(classBytes)
        let indexRaw = vmAllocate(indexBytes)
        let outRaw = vmAllocate(outBytes)
        let contextRaw = vmAllocate(MemoryLayout<CensusContext>.stride)
        defer {
            vmDeallocate(classRaw, classBytes)
            vmDeallocate(indexRaw, indexBytes)
            vmDeallocate(outRaw, outBytes)
            vmDeallocate(contextRaw, MemoryLayout<CensusContext>.stride)
        }
        let classBuffer = classRaw.bindMemory(to: UInt.self, capacity: sorted.count)
        let indexBuffer = indexRaw.bindMemory(to: Int.self, capacity: sorted.count)
        for (slot, entry) in sorted.enumerated() {
            classBuffer[slot] = entry.element
            indexBuffer[slot] = entry.offset
        }
        let out = outRaw.bindMemory(to: CensusEntry.self, capacity: limit)
        let context = contextRaw.bindMemory(to: CensusContext.self, capacity: 1)
        context.initialize(to: CensusContext(classes: classBuffer, classCount: sorted.count, mask: isaMask,
                                             out: out, count: 0, limit: limit))
        walkZones(context: contextRaw, census: true)
        var results: [(block: UInt, size: UInt, classIndex: Int)] = []
        results.reserveCapacity(context.pointee.count)
        for index in 0..<context.pointee.count {
            results.append((out[index].block, out[index].size, indexBuffer[out[index].classSlot]))
        }
        return results
    }

    /// From one `PropertyList.Element`, follows the elements that point at it until none do, and
    /// returns those heads (bit-flipped). SwiftUI environments are linked lists of these that share
    /// their tails, so the walk can branch.
    static func propertyListHeads(from encodedElement: UInt, elementClass: UInt) -> (heads: [UInt], walked: Int, live: Int) {
        let elements = liveObjects(of: [elementClass], limit: 400_000)
        let isElement = Set(elements.map(\.block))
        var parents: [UInt: [UInt]] = [:]
        for element in elements {
            guard let words = UnsafePointer<UInt>(bitPattern: ~element.block) else { continue }
            for index in 1..<Int(min(element.size, 256) / 8) where isElement.contains(~words[index]) && ~words[index] != element.block {
                parents[~words[index], default: []].append(element.block)
            }
        }
        var heads: [UInt] = []
        var visited: Set<UInt> = [encodedElement]
        var queue = [encodedElement]
        while let current = queue.popLast(), visited.count < 20_000 {
            let up = parents[current] ?? []
            if up.isEmpty {
                heads.append(current)
                continue
            }
            for parent in up where visited.insert(parent).inserted {
                queue.append(parent)
            }
        }
        return (heads, visited.count, elements.count)
    }

    /// Counts live objects of SwiftUI, hosting, presentation and sheet classes, to show which host survived.
    static func census(classes: [UInt: String]) {
        let interesting = classes.filter { _, name in
            ["SwiftUI", "Hosting", "ViewGraph", "Presentation", "Sheet", "MapPanel"].contains { name.contains($0) }
        }
        let pointers = Array(interesting.keys)
        let live = liveObjects(of: pointers, limit: 100_000)
        var counts: [Int: Int] = [:]
        var examples: [Int: [UInt]] = [:]
        for entry in live {
            counts[entry.classIndex, default: 0] += 1
            if examples[entry.classIndex, default: []].count < 3 { examples[entry.classIndex, default: []].append(entry.block) }
        }
        print("LEAKDIAG census: \(live.count) live objects of \(pointers.count) watched classes")
        for (index, count) in counts.sorted(by: { $0.value > $1.value }).prefix(40) {
            let name = interesting[pointers[index]] ?? "?"
            print("LEAKDIAG   \(count) x \(name) e.g. \((examples[index] ?? []).map(hex))")
        }
    }

    static let isaMask: UInt = {
        let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "objc_debug_isa_class_mask")
        return symbol?.load(as: UInt.self) ?? UInt.max
    }()

    static func knownClasses() -> [UInt: String] {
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
        let isa = words[0] & isaMask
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
    /// Start, size and protection of the VM region holding `~encoded`.
    private static func regionInfo(encoded: UInt) -> String {
        var address = vm_address_t(~encoded)
        var size: vm_size_t = 0
        var info = vm_region_basic_info_data_64_t()
        var count = mach_msg_type_number_t(MemoryLayout<vm_region_basic_info_data_64_t>.size / MemoryLayout<Int32>.size)
        var object: mach_port_t = 0
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: Int32.self, capacity: Int(count)) {
                vm_region_64(mach_task_self_, &address, &size, VM_REGION_BASIC_INFO_64, $0, &count, &object)
            }
        }
        guard result == KERN_SUCCESS else { return "(no region)" }
        return "[region 0x\(String(UInt(address), radix: 16)) size \(size) prot \(info.protection) shared \(info.shared)]"
    }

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

/// `vm_range_recorder_t` for `liveObjects`: records blocks whose masked isa is a watched class.
/// Stores addresses bit-flipped. Runs with the zones locked, so it only touches preallocated memory.
@_optimize(speed)
private nonisolated func referrerScanCensus(
    _ task: task_t, _ rawContext: UnsafeMutableRawPointer?, _ type: UInt32,
    _ ranges: UnsafeMutablePointer<vm_range_t>?, _ rangeCount: UInt32
) {
    guard let rawContext, let ranges else { return }
    let context = rawContext.assumingMemoryBound(to: ReferrerScan.CensusContext.self)
    var rangeIndex = 0
    while rangeIndex < Int(rangeCount) {
        defer { rangeIndex += 1 }
        let start = UInt(ranges[rangeIndex].address)
        let size = UInt(ranges[rangeIndex].size)
        guard size >= 16, context.pointee.count < context.pointee.limit,
              let first = UnsafePointer<UInt>(bitPattern: start) else { continue }
        let isa = first.pointee & context.pointee.mask
        var low = 0
        var high = context.pointee.classCount
        while low < high {
            let middle = (low + high) / 2
            if context.pointee.classes[middle] < isa { low = middle + 1 } else { high = middle }
        }
        if low < context.pointee.classCount, context.pointee.classes[low] == isa {
            context.pointee.out[context.pointee.count] = ReferrerScan.CensusEntry(block: ~start, size: size, classSlot: low)
            context.pointee.count += 1
        }
    }
}

// swiftlint:enable cyclomatic_complexity function_body_length large_tuple
