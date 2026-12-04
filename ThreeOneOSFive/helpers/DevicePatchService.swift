import Foundation

enum DevicePatchService {
    private struct CachedReceipt {
        let receipt: PatchTransactionReceipt?
    }

    private enum ReceiptCache {
        static let lock = NSLock()
        static var entries: [UUID: CachedReceipt] = [:]

        static func lookup(_ projectID: UUID, loader: () -> PatchTransactionReceipt?) -> PatchTransactionReceipt? {
            lock.lock()
            if let cached = entries[projectID] {
                lock.unlock()
                return cached.receipt
            }
            lock.unlock()

            let loaded = loader()
            lock.lock()
            let result = entries[projectID]?.receipt ?? loaded
            if entries[projectID] == nil {
                entries[projectID] = CachedReceipt(receipt: loaded)
            }
            lock.unlock()
            return result
        }

        static func invalidate(projectID: UUID?) {
            lock.lock()
            if let projectID {
                entries.removeValue(forKey: projectID)
            } else {
                entries.removeAll()
            }
            lock.unlock()
        }

        static func warm(projectIDs: [UUID], backupRoot: URL) {
            lock.lock()
            let missing = projectIDs.filter { entries[$0] == nil }
            lock.unlock()
            guard !missing.isEmpty else { return }

            var batch: [UUID: CachedReceipt] = [:]
            for id in missing {
                batch[id] = CachedReceipt(
                    receipt: PatchTransaction.latestReceipt(projectID: id, backupRoot: backupRoot)
                )
            }

            lock.lock()
            for (id, entry) in batch where entries[id] == nil {
                entries[id] = entry
            }
            lock.unlock()
        }
    }

    static func invalidateReceiptCache(for projectID: UUID? = nil) {
        ReceiptCache.invalidate(projectID: projectID)
    }

    static func preloadReceipts(for projectIDs: [UUID]) {
        guard let backupRoot = try? PatchProjectLibrary.backupRootURL() else { return }
        ReceiptCache.warm(projectIDs: projectIDs, backupRoot: backupRoot)
    }

    static func apply(project: PatchProject) throws -> PatchTransactionReceipt {
        defer { ReceiptCache.invalidate(projectID: project.id) }
        let bundleIDs = orderedBundleIdentifiers(in: project)
        return try withResolvedContainers(bundleIDs: bundleIDs) { roots in
            try PatchTransaction.apply(
                project: project,
                backupRoot: try PatchProjectLibrary.backupRootURL(),
                containerResolver: { bundleID in
                    guard let root = roots[bundleID] else {
                        throw PatchPackageError.targetAppUnavailable(bundleID)
                    }
                    return root
                }
            )
        }
    }

    static func inspectRestore(receipt: PatchTransactionReceipt) throws -> PatchRestoreInspection {
        let bundleIDs = try PatchTransaction.requiredBundleIdentifiers(for: receipt)
        return try withResolvedContainers(bundleIDs: bundleIDs) { roots in
            try PatchTransaction.inspectRestore(
                receipt: receipt,
                containerResolver: { bundleID in
                    guard let root = roots[bundleID] else {
                        throw PatchPackageError.targetAppUnavailable(bundleID)
                    }
                    return root
                }
            )
        }
    }

    static func restore(
        receipt: PatchTransactionReceipt,
        allowChangedTargets: Bool = false
    ) throws {
        defer { ReceiptCache.invalidate(projectID: receipt.projectID) }
        let bundleIDs = try PatchTransaction.requiredBundleIdentifiers(for: receipt)
        try withResolvedContainers(bundleIDs: bundleIDs) { roots in
            try PatchTransaction.restore(
                receipt: receipt,
                allowChangedTargets: allowChangedTargets,
                containerResolver: { bundleID in
                    guard let root = roots[bundleID] else {
                        throw PatchPackageError.targetAppUnavailable(bundleID)
                    }
                    return root
                }
            )
        }
    }

    static func resetToAppliedState(
        receipt: PatchTransactionReceipt,
        project: PatchProject
    ) throws {
        defer { ReceiptCache.invalidate(projectID: project.id) }
        let bundleIDs = try PatchTransaction.requiredBundleIdentifiers(for: receipt)
        try withResolvedContainers(bundleIDs: bundleIDs) { roots in
            try PatchTransaction.resetToAppliedState(
                receipt: receipt,
                fallbackProject: project,
                containerResolver: { bundleID in
                    guard let root = roots[bundleID] else {
                        throw PatchPackageError.targetAppUnavailable(bundleID)
                    }
                    return root
                }
            )
        }
    }

    struct RestoreAllSummary {
        let restoredReceipts: Int
        let restoredDefaultFiles: Int
    }

    private static let defaultGameBundleID = "com.garena.ffvn"
    private static let defaultGameFiles: [(fileName: String, relativePath: String)] = [
        (
            "assetindexer.U6Zffc4YIR3DslNj3cXvYGAqz58~3D",
            "Documents/contentcache/Compulsory/ios/gameassetbundles/avatar/assetindexer.U6Zffc4YIR3DslNj3cXvYGAqz58~3D"
        ),
        (
            "shaders.P0K3UG2TfecMBhWMMV~2Fu8ReudIk~3D",
            "Documents/contentcache/Optional/ios/gameassetbundles/shaders.P0K3UG2TfecMBhWMMV~2Fu8ReudIk~3D"
        ),
        (
            "optionalavatarres_commonab_shader.BNrjwQsbTrqz6jACY9i6FB6DyYI~3D",
            "Documents/contentcache/Optional/ios/optionalavatarres/gameassetbundles/optionalavatarres_commonab_shader.BNrjwQsbTrqz6jACY9i6FB6DyYI~3D"
        )
    ]

    private static func loadBundledDefaultFile(named fileName: String) -> Data? {
        let candidates: [URL?] = [
            Bundle.main.bundleURL.appendingPathComponent(fileName),
            Bundle.main.bundleURL.appendingPathComponent("filegoc").appendingPathComponent(fileName),
            Bundle.main.url(forResource: fileName, withExtension: nil)
        ]
        for url in candidates.compactMap({ $0 }) {
            if let data = try? Data(contentsOf: url), !data.isEmpty {
                return data
            }
        }
        return nil
    }

    /// Restores every active patch receipt and overwrites Free Fire's core mod
    /// targets with the 3 bundled original files from `filegoc`, even if no mod
    /// was previously recorded as applied.
    static func restoreAllToDefaults() throws -> RestoreAllSummary {
        defer { ReceiptCache.invalidate(projectID: nil) }

        var restoredReceiptCount = 0
        if let backupRoot = try? PatchProjectLibrary.backupRootURL(),
           let dirs = try? FileManager.default.contentsOfDirectory(
                at: backupRoot,
                includingPropertiesForKeys: nil,
                options: [.skipsHiddenFiles]
           ) {
            for dir in dirs {
                guard let projectID = UUID(uuidString: dir.lastPathComponent),
                      let receipt = PatchTransaction.latestReceipt(
                        projectID: projectID,
                        backupRoot: backupRoot
                      ) else {
                    continue
                }
                if (try? restore(receipt: receipt, allowChangedTargets: true)) != nil {
                    restoredReceiptCount += 1
                }
            }
        }

        let targets: [PatchTransaction.DefaultFileRestoreTarget] = try defaultGameFiles.map { item in
            guard let data = loadBundledDefaultFile(named: item.fileName) else {
                throw PatchPackageError.restoreFailed
            }
            return PatchTransaction.DefaultFileRestoreTarget(
                bundleID: defaultGameBundleID,
                relativePath: item.relativePath,
                data: data
            )
        }

        try withResolvedContainers(bundleIDs: [defaultGameBundleID]) { roots in
            try PatchTransaction.overwriteTargetsResilient(
                targets,
                containerResolver: { bundleID in
                    guard let root = roots[bundleID] else {
                        throw PatchPackageError.targetAppUnavailable(bundleID)
                    }
                    return root
                }
            )
        }

        return RestoreAllSummary(
            restoredReceipts: restoredReceiptCount,
            restoredDefaultFiles: targets.count
        )
    }

    static func latestReceipt(projectID: UUID) -> PatchTransactionReceipt? {
        ReceiptCache.lookup(projectID) {
            guard let backupRoot = try? PatchProjectLibrary.backupRootURL() else { return nil }
            return PatchTransaction.latestReceipt(projectID: projectID, backupRoot: backupRoot)
        }
    }

    private static func orderedBundleIdentifiers(in project: PatchProject) -> [String] {
        project.allBundleIdentifiers
    }

    private static func withResolvedContainers<T>(
        bundleIDs: [String],
        operation: ([String: URL]) throws -> T
    ) throws -> T {
        var roots: [String: URL] = [:]

        for bundleID in bundleIDs {
            guard let path = ContainerStore.resolveAppContainerPath(bundleID: bundleID),
                  ContainerStore.isApplicationContainerPath(path) else {
                if LegacyIOS14To16ContainerAccess.isLegacyIOSRange,
                   let deniedDetail = LegacyIOS14To16ContainerAccess.diagnoseUnavailableTarget(bundleID: bundleID) {
                    throw PatchPackageError.targetAppAccessDenied(bundleID, deniedDetail)
                }
                if let deniedDetail = ContainerStore.diagnoseUnavailableTarget(bundleID: bundleID) {
                    throw PatchPackageError.targetAppAccessDenied(bundleID, deniedDetail)
                }
                throw PatchPackageError.targetAppUnavailable(bundleID)
            }
            if ExploitSupportPolicy.worseQueryAvailable {
                WQBridgeGrant(path)
            }
            roots[bundleID] = PatchPathValidator.canonicalFileURL(URL(fileURLWithPath: path, isDirectory: true))
        }
        return try operation(roots)
    }
}
