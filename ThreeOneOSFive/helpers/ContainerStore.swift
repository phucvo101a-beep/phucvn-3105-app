import Foundation
import Darwin
import UIKit

// MARK: - Models

struct InstalledApp: Identifiable, Hashable {
    let bundleID: String
    let name: String
    let containerPath: String
    let version: String
    let icon: UIImage?

    var id: String { bundleID }
    var displayName: String {
        AppDisplayNamePolicy.resolve(bundleID: bundleID, candidates: [name])
    }

    static func == (lhs: InstalledApp, rhs: InstalledApp) -> Bool { lhs.id == rhs.id }
    func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

struct FileEntry: Identifiable, Hashable {
    let name: String
    let path: String
    let isDirectory: Bool
    let size: Int64
    let modifiedAt: Date?
    let childCount: Int?

    var id: String { path }
    var sizeText: String {
        guard size >= 0 else { return "—" }
        return ByteCountFormatter.string(fromByteCount: size, countStyle: .file)
    }

    init(
        name: String,
        path: String,
        isDirectory: Bool,
        size: Int64,
        modifiedAt: Date? = nil,
        childCount: Int? = nil
    ) {
        self.name = name
        self.path = path
        self.isDirectory = isDirectory
        self.size = size
        self.modifiedAt = modifiedAt
        self.childCount = childCount
    }

    func withDirectorySummary(_ summary: FileBrowserDirectorySummary?) -> FileEntry {
        FileEntry(
            name: name,
            path: path,
            isDirectory: isDirectory,
            size: summary?.byteCount ?? -2,
            modifiedAt: modifiedAt,
            childCount: summary?.childCount
        )
    }
}

// MARK: - Store

enum ContainerStore {
    static let appDataRoot = "/var/mobile/Containers/Data/Application"
    static let systemDataRoot = "/var/mobile/Containers/Data/System"
    private static var shouldUseBadQuery: Bool {
        ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 26
    }
    private static let applicationBundleRoots: [(path: String, nested: Bool)] = [
        ("/var/containers/Bundle/Application", true),
        ("/Applications", false),
        ("/System/Applications", false)
    ]
    static let researchAppIdentifiers = [
        "com.apple.mobilesafari", "com.apple.mobilenotes", "com.apple.Maps",
        "com.apple.facetime", "com.apple.iBooks", "com.apple.podcasts",
        "com.apple.PosterBoard", "com.apple.mobilemail", "com.apple.weather",
        "com.apple.camera", "com.apple.Health", "com.apple.Fitness",
        "com.apple.tips", "com.apple.Passbook", "com.apple.reminders",
        "com.apple.stocks", "com.apple.news", "com.apple.Home", "com.apple.tv",
        "com.apple.shortcuts", "com.apple.freeform", "com.apple.calculator",
        "com.apple.MobileSMS", "com.apple.InCallService", "com.apple.Preferences",
        "com.apple.springboard", "com.apple.Photos", "com.apple.AppStore",
        "com.apple.Music", "com.apple.Bridge", "com.apple.Clock",
        "com.apple.VoiceMemos", "com.apple.Translate", "com.apple.measure",
        "com.apple.compass", "com.apple.Magnifier", "com.apple.DocumentsApp"
    ]

    private static let resolvedPathLock = NSLock()
    private static var resolvedPathCache: [String: String] = [:]
    private static let resolvedPathDefaultsPrefix = "ContainerStore.ResolvedAppPath."

    static func resolveAppContainerPath(bundleID: String) -> String? {
        if LegacyIOS14To16ContainerAccess.isLegacyIOSRange {
            return LegacyIOS14To16ContainerAccess.resolveAppContainerPath(bundleID: bundleID)
        }
        guard (try? PatchPathValidator.canonicalBundleIdentifier(bundleID)) == bundleID else {
            return nil
        }

        if let cached = cachedVerifiedContainerPath(for: bundleID) {
            return cached
        }

        var lookupError: NSString?
        if let path = MCMActivateContainerPath(2, bundleID, false, &lookupError),
           isApplicationContainerPath(path) {
            let canonical = ContainerDiscoveryMerger.canonicalPath(path)
            // On iOS 26/27, also grant the container root so nested access works.
            if shouldUseBadQuery {
                WQBridgeGrant(canonical)
            }
            storeResolvedContainerPath(canonical, for: bundleID)
            log("patch: MHA-C2 resolved \(bundleID)")
            return canonical
        }
        let detail = lookupError.map(String.init) ?? "unavailable"
        log("patch: MHA-C2 could not resolve \(bundleID), detail=\(detail)")

        // Fast direct catalog check (LS/API on iOS 17-26.x or LocalDevBridge cache)
        // before launching an expensive LaunchServices/inode scan.
        if let directPath = resolveAppContainerPathFromDirectCatalog(bundleID: bundleID) {
            storeResolvedContainerPath(directPath, for: bundleID)
            log("patch: direct catalog resolved \(bundleID)")
            return directPath
        }

        // iOS 26/27: Try worse_query LaunchServices csstore + directory list + container label/artifact scan.
        if shouldUseBadQuery, ExploitSupportPolicy.worseQueryAvailable {
            if let wqPath = resolveAppContainerPathByWQScan(bundleID: bundleID) {
                storeResolvedContainerPath(wqPath, for: bundleID)
                log("patch: WQBridge scan resolved \(bundleID)")
                return wqPath
            }
        }

        // Fallback for iOS builds where MCM refuses to hand out sandbox
        // tokens (e.g. iOS 18.1.x): scan the app-data root with the inode
        // walk and read each container's MCM metadata plist or artifacts.
        if let scanned = resolveAppContainerPathByMetadataScan(bundleID: bundleID) {
            storeResolvedContainerPath(scanned, for: bundleID)
            log("patch: filesystem metadata scan resolved \(bundleID)")
            return scanned
        }
        return nil
    }

    private static func resolveAppContainerPathFromDirectCatalog(bundleID: String) -> String? {
        var candidates: [String] = []
        let apiCatalog = installedAppInfo() as? [String: [String: Any]] ?? [:]
        if let container = apiCatalog[bundleID]?["container"] as? String, !container.isEmpty {
            candidates.append(container)
        }
        if let localApp = LocalDevBridge.shared.installedApps.first(where: { $0.bundle_id == bundleID }),
           let path = localApp.container_path, !path.isEmpty {
            candidates.append(path)
        }

        for raw in candidates {
            let canonical = ContainerDiscoveryMerger.canonicalPath(raw)
            guard isApplicationContainerPath(canonical) else { continue }
            if shouldUseBadQuery && ExploitSupportPolicy.worseQueryAvailable {
                _ = WQBridgeGrant(canonical)
            } else if shouldUseBadQuery {
                _ = grantContainerAccess(canonical)
            }
            if containerExistsAndMatchesBundle(canonical, bundleID: bundleID) {
                return canonical
            }
        }
        return nil
    }

    /// Resolves an app container using WQBridge LaunchServices csstore,
    /// direct root traversal (iOS 27+), and confirmed enumerate + label/artifact scan.
    private static func resolveAppContainerPathByWQScan(bundleID: String) -> String? {
        var collectedDirs: [String] = []
        var seenDirs = Set<String>()
        func appendCandidate(_ rawPath: String) {
            let canonical = ContainerDiscoveryMerger.canonicalPath(rawPath)
            guard isApplicationContainerPath(canonical),
                  seenDirs.insert(canonical).inserted else {
                return
            }
            collectedDirs.append(canonical)
        }

        // 1. Try LaunchServices csstore container paths first (seeded by store hint if cold-start).
        var lsPaths = WQBridgeLSContainerPaths(nil)
        if lsPaths == nil || lsPaths?.isEmpty == true,
           let storeHint = discoverLaunchServicesStoreHint() {
            log("patch: seeding LaunchServices store hint \(storeHint)")
            lsPaths = WQBridgeLSContainerPaths(storeHint)
        }
        if let lsPaths {
            for path in lsPaths {
                appendCandidate(path)
            }
        }

        if let matched = matchContainerPath(for: bundleID, in: collectedDirs, allowArtifactProbe: true) {
            WQBridgeGrant(matched)
            return matched
        }

        // 2. On iOS 27+, worse_query can grant the Application containers parent directly (<20ms),
        //    avoiding both the 20s csstore scan and the user-prompted full inode scan.
        let canonicalRoot = ContainerDiscoveryMerger.canonicalPath(appDataRoot)
        _ = WQBridgeGrant(canonicalRoot)
        if let directNames = (try? FileManager.default.contentsOfDirectory(atPath: canonicalRoot)) ?? WQBridgeListDirectory(canonicalRoot, nil) {
            for name in directNames where UUID(uuidString: name) != nil {
                appendCandidate((canonicalRoot as NSString).appendingPathComponent(name))
            }
        }
        if let matched = matchContainerPath(for: bundleID, in: collectedDirs, allowArtifactProbe: true) {
            WQBridgeGrant(matched)
            return matched
        }

        // 3. Fallback to full WQBridgeEnumerate (handles LS reverse scan + confirmed full inode scan).
        if let dirs = WQBridgeEnumerate(appDataRoot, 0) {
            for dir in dirs {
                appendCandidate(dir)
            }
            if let matched = matchContainerPath(for: bundleID, in: collectedDirs, allowArtifactProbe: true) {
                WQBridgeGrant(matched)
                return matched
            }
        }

        return nil
    }

    private static func matchContainerPath(
        for bundleID: String,
        in directories: [String],
        allowArtifactProbe: Bool
    ) -> String? {
        guard !directories.isEmpty else { return nil }

        // Pass 1: Fast csstore lookup first (avoids unnecessary wq_grant calls across 200+ folders),
        // then confirm with WQBridgeContainerLabel if needed.
        for dir in directories {
            if let lsBundle = WQBridgeBundleIDForContainer(dir), lsBundle == bundleID {
                var st = stat()
                let exists = FileManager.default.fileExists(atPath: dir) || WQBridgeStatFile(dir, &st)
                if exists {
                    if let confirmed = WQBridgeContainerLabel(dir), !confirmed.isEmpty, confirmed != bundleID {
                        continue
                    }
                    return dir
                }
            }
        }

        for dir in directories {
            if let label = WQBridgeContainerLabel(dir), label == bundleID {
                return dir
            }
        }

        guard allowArtifactProbe else { return nil }

        // Pass 2: Fallback when xattr and csstore layout cannot identify labels.
        for dir in directories {
            if let metadata = readContainerMetadata(containerPath: dir),
               metadata.bundleID == bundleID {
                return dir
            }
            if matchesContainerArtifactsWQ(dir, bundleID: bundleID) {
                return dir
            }
        }
        return nil
    }

    private static func newestLaunchServicesStore(in cacheDirs: [String]) -> String? {
        var bestPath: String?
        var bestMtime: Int64 = -1
        for cacheDir in cacheDirs {
            _ = WQBridgeGrantAncestors(cacheDir)
            let names = (try? FileManager.default.contentsOfDirectory(atPath: cacheDir))
                ?? WQBridgeListDirectory(cacheDir, nil)
                ?? []
            for name in names {
                guard name.hasPrefix("com.apple.LaunchServices-"),
                      name.hasSuffix(".csstore") else {
                    continue
                }
                let full = (cacheDir as NSString).appendingPathComponent(name)
                var st = stat()
                if WQBridgeStatFile(full, &st), (st.st_mode & S_IFMT) == S_IFREG, st.st_size >= 4096 {
                    let sec = Int64(st.st_mtimespec.tv_sec)
                    if bestPath == nil || sec > bestMtime {
                        bestPath = full
                        bestMtime = sec
                    }
                }
            }
        }
        return bestPath
    }

    private static func discoverLaunchServicesStoreHint() -> String? {
        var fastDirs: [String] = []
        var seenDirs = Set<String>()
        func appendUnique(_ raw: String, into list: inout [String]) {
            let canonical = ContainerDiscoveryMerger.canonicalPath(raw)
            guard !canonical.isEmpty, seenDirs.insert(canonical).inserted else { return }
            list.append(canonical)
        }

        var serviceLookupError: NSString?
        if let servicePath = MCMActivateContainerPath(10, "com.apple.lsd", false, &serviceLookupError) {
            appendUnique((servicePath as NSString).appendingPathComponent("Library/Caches"), into: &fastDirs)
        }
        appendUnique("/var/db/lsd", into: &fastDirs)
        appendUnique("/var/mobile/Library/Caches", into: &fastDirs)

        if let fastHit = newestLaunchServicesStore(in: fastDirs) {
            return fastHit
        }

        if ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 27 {
            var sysDirs: [String] = []
            let sysRoot = ContainerDiscoveryMerger.canonicalPath(systemDataRoot)
            _ = WQBridgeGrant(sysRoot)
            let sysNames = (try? FileManager.default.contentsOfDirectory(atPath: sysRoot))
                ?? WQBridgeListDirectory(sysRoot, nil)
                ?? []
            for name in sysNames where UUID(uuidString: name) != nil {
                let dir = (sysRoot as NSString).appendingPathComponent(name)
                let label = WQBridgeContainerLabel(dir) ?? readContainerMetadata(containerPath: dir)?.bundleID
                if label == "com.apple.lsd" {
                    appendUnique((dir as NSString).appendingPathComponent("Library/Caches"), into: &sysDirs)
                }
            }
            if let sysHit = newestLaunchServicesStore(in: sysDirs) {
                return sysHit
            }
        }

        return nil
    }

    private static func matchesContainerArtifactsWQ(_ containerPath: String, bundleID: String) -> Bool {
        let fm = FileManager.default
        let hasWQ = shouldUseBadQuery && ExploitSupportPolicy.worseQueryAvailable
        let lib = (containerPath as NSString).appendingPathComponent("Library")

        func pathExists(_ path: String) -> Bool {
            if fm.fileExists(atPath: path) { return true }
            if hasWQ {
                var st = stat()
                if WQBridgeStatFile(path, &st) { return true }
            }
            return false
        }

        let probePaths = [
            ((lib as NSString).appendingPathComponent("Saved Application State") as NSString)
                .appendingPathComponent("\(bundleID).savedState"),
            ((lib as NSString).appendingPathComponent("Preferences") as NSString)
                .appendingPathComponent("\(bundleID).plist"),
            ((lib as NSString).appendingPathComponent("Cookies") as NSString)
                .appendingPathComponent("\(bundleID).binarycookies"),
            ((lib as NSString).appendingPathComponent("WebKit") as NSString)
                .appendingPathComponent(bundleID)
        ]
        for probe in probePaths where pathExists(probe) {
            return true
        }

        for snapRel in ["SplashBoard/Snapshots", "Caches/Snapshots"] {
            let snapDir = (lib as NSString).appendingPathComponent(snapRel)
            let entries: [String]
            if let direct = try? fm.contentsOfDirectory(atPath: snapDir) {
                entries = direct
            } else if hasWQ, let listed = WQBridgeListDirectory(snapDir, nil) {
                entries = listed
            } else {
                entries = []
            }
            if entries.contains(where: { $0 == bundleID || $0.hasPrefix("\(bundleID) - ") }) {
                return true
            }
        }
        return false
    }

    private static func containerExistsAndMatchesBundle(_ canonicalPath: String, bundleID: String) -> Bool {
        let fm = FileManager.default
        let hasWQ = shouldUseBadQuery && ExploitSupportPolicy.worseQueryAvailable
        if hasWQ {
            var st = stat()
            guard fm.fileExists(atPath: canonicalPath) || WQBridgeStatFile(canonicalPath, &st) else {
                return false
            }
            if let label = WQBridgeContainerLabel(canonicalPath), !label.isEmpty {
                return label == bundleID
            }
            if let lsBundle = WQBridgeBundleIDForContainer(canonicalPath), !lsBundle.isEmpty {
                return lsBundle == bundleID
            }
        } else {
            guard fm.fileExists(atPath: canonicalPath) else { return false }
        }
        if let meta = readContainerMetadata(containerPath: canonicalPath), !meta.bundleID.isEmpty {
            return meta.bundleID == bundleID
        }
        return matchesContainerArtifactsWQ(canonicalPath, bundleID: bundleID)
    }

    private static func cachedVerifiedContainerPath(for bundleID: String) -> String? {
        resolvedPathLock.lock()
        let mem = resolvedPathCache[bundleID]
        resolvedPathLock.unlock()

        let candidate = mem ?? UserDefaults.standard.string(forKey: resolvedPathDefaultsPrefix + bundleID)
        guard let raw = candidate else { return nil }
        let canonical = ContainerDiscoveryMerger.canonicalPath(raw)
        guard isApplicationContainerPath(canonical),
              containerExistsAndMatchesBundle(canonical, bundleID: bundleID) else {
            resolvedPathLock.lock()
            resolvedPathCache.removeValue(forKey: bundleID)
            resolvedPathLock.unlock()
            UserDefaults.standard.removeObject(forKey: resolvedPathDefaultsPrefix + bundleID)
            return nil
        }

        if shouldUseBadQuery && ExploitSupportPolicy.worseQueryAvailable {
            _ = WQBridgeGrant(canonical)
        }
        resolvedPathLock.lock()
        resolvedPathCache[bundleID] = canonical
        resolvedPathLock.unlock()
        return canonical
    }

    private static func storeResolvedContainerPath(_ path: String, for bundleID: String) {
        let canonical = ContainerDiscoveryMerger.canonicalPath(path)
        resolvedPathLock.lock()
        resolvedPathCache[bundleID] = canonical
        resolvedPathLock.unlock()
        UserDefaults.standard.set(canonical, forKey: resolvedPathDefaultsPrefix + bundleID)
    }

    static func diagnoseUnavailableTarget(bundleID: String) -> String? {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        if v.majorVersion == 27 && ExploitSupportPolicy.isWorseQueryPatched(build: AppInfo.osBuild) {
            return "iOS \(AppInfo.osVersion) (\(AppInfo.osBuild)) đã bị Apple vá lỗ hổng worse_query nên không thể mở thư mục dữ liệu ứng dụng khác."
        }

        if v.majorVersion >= 26 {
            if !ExploitSupportPolicy.worseQueryAvailable {
                let diag = WQBridgeAppGroupDiagnostics()
                return "Ứng dụng 3105 thiếu quyền App Group (No App Group) nên worse_query không thể hoạt động trên iOS \(AppInfo.osVersion).\n\nNguyên nhân thường gặp khi ký IPA bằng ESign / GBox / Scarlet / chứng chỉ miễn phí (profile wildcard *) làm mất entitlement com.apple.security.application-groups.\nHãy cài qua AltStore / SideStore / LiveContainer hoặc ký lại bằng chứng chỉ + profile Explicit có App Group.\n\n[Chi tiết kiểm tra]\n\(diag)"
            }

            if WQBridgeFullScanWasDeclined() {
                return "Quá trình quét tìm thư mục Free Fire bị hủy hoặc không thể bật hộp thoại xác nhận.\n\nHãy thử mở tab 'Tệp' để tải danh sách ứng dụng trước, hoặc bấm Áp dụng lại và chọn 'Bắt đầu quét' nếu hệ thống hỏi."
            }

            let installedVariants: [(id: String, name: String)] = [
                ("com.dts.freefiremax", "Free Fire MAX"),
                ("com.dts.freefireth", "Free Fire Quốc tế")
            ]
            if bundleID == "com.garena.ffvn",
               let lsPaths = WQBridgeLSContainerPaths(nil) {
                for variant in installedVariants {
                    let found = lsPaths.contains { path in
                        isApplicationContainerPath(path) && (
                            WQBridgeBundleIDForContainer(path) == variant.id ||
                            WQBridgeContainerLabel(path) == variant.id
                        )
                    }
                    if found {
                        return "Thiết bị đang cài \(variant.name) (\(variant.id)), không phải Free Fire VN (\(bundleID)) nên không thể áp dụng gói mod FFVN."
                    }
                }
            }
            return nil
        }

        if v.majorVersion == 17 || v.majorVersion == 18 {
            if !KernelExploit.hasSandboxAccess() {
                return "Quyền truy cập ngoài sandbox (kexploit) chưa được kích hoạt trên iOS \(AppInfo.osVersion) (\(AppInfo.osBuild)).\n\nNếu bạn đang dùng iOS 18.7.2 trở lên, cần Jailbreak hoặc TrollStore; nếu ở iOS 17.0–18.7.1, hãy thử mở lại app để chạy lại kexploit."
            }
        }
        return nil
    }

    static func resolveAppContainerPathByMetadataScan(bundleID: String) -> String? {
        // iOS < 26: kernel R/W is enough, no need to require full sandbox escape.
        // iOS 26+: WQBridge grants allow reading metadata even without kexploit.
        let hasWQ = shouldUseBadQuery && ExploitSupportPolicy.worseQueryAvailable
        if !hasWQ && KernelExploit.requiresSandboxEscape && !KernelExploit.hasSandboxAccess() {
            log("patch: metadata scan skipped — sandbox access not active")
            return nil
        }
        let dirs = enumerateDirectories(path: appDataRoot)
        guard !dirs.isEmpty else {
            log("patch: metadata scan unavailable — no containers enumerated")
            return nil
        }
        for dir in dirs {
            guard UUID(uuidString: (dir as NSString).lastPathComponent) != nil else { continue }
            let canonical = ContainerDiscoveryMerger.canonicalPath(dir)
            guard isApplicationContainerPath(canonical) else { continue }
            if let metadata = readContainerMetadata(containerPath: canonical),
               metadata.bundleID == bundleID {
                return canonical
            }
            if matchesContainerArtifactsWQ(canonical, bundleID: bundleID) {
                return canonical
            }
        }
        return nil
    }

    // MARK: Primary — MobileInstallation / LSApplicationWorkspace

    static func installedAppsFromAPI() -> [InstalledApp] {
        let raw = installedAppInfo() as? [String: [String: Any]] ?? [:]
        var apps: [InstalledApp] = []
        var missingContainer = 0
        for (bundleID, info) in raw {
            var containerPath = info["container"] as? String ?? ""
            if containerPath.isEmpty {
                var lookupError: NSString?
                if let resolved = MCMActivateContainerPath(2, bundleID, false, &lookupError),
                   isApplicationContainerPath(resolved) {
                    containerPath = resolved
                } else {
                    missingContainer += 1
                }
            }
            // Skip entries we cannot browse — empty path is dropped by mergers anyway.
            guard !containerPath.isEmpty else { continue }
            apps.append(InstalledApp(
                bundleID: bundleID,
                name: info["name"] as? String ?? "",
                containerPath: containerPath,
                version: info["version"] as? String ?? "",
                icon: info["icon"] as? UIImage
            ))
        }
        log("browser: LS/API apps=\(apps.count) raw=\(raw.count) missingContainer=\(missingContainer)")
        return apps
    }

    static func applicationBundleMetadataCatalog() -> [String: ApplicationBundleMetadata] {
        var catalog: [String: ApplicationBundleMetadata] = [:]
        for root in applicationBundleRoots {
            for metadata in applicationBundleMetadata(at: root.path, nested: root.nested) {
                catalog[metadata.bundleID] = metadata
            }
        }
        log("browser: app-bundle metadata resolved \(catalog.count) names")
        return catalog
    }

    static func applyingBundleMetadata(
        to apps: [InstalledApp],
        catalog: [String: ApplicationBundleMetadata]
    ) -> [InstalledApp] {
        apps.map { app in
            guard let metadata = catalog[app.bundleID] else { return app }
            return InstalledApp(
                bundleID: app.bundleID,
                name: AppDisplayNamePolicy.resolve(
                    bundleID: app.bundleID,
                    candidates: [metadata.displayName, app.name]
                ),
                containerPath: app.containerPath,
                version: app.version.isEmpty ? metadata.version : app.version,
                icon: app.icon
            )
        }
    }

    static func dynamicAppIdentifiers() -> [String] {
        var enumerationError: NSString?
        let identifiers = MCMEnumerateIdentifiersForClass(2, 1_024, &enumerationError)
        let enumerationDetail = enumerationError.map { String($0) } ?? "none"
        log("browser: MCM class-2 identifiers=\(identifiers.count) detail=\(enumerationDetail)")
        return identifiers
    }

    static func installedAppsFromMCM(
        identifiers: [String]? = nil,
        bundleMetadata: [String: ApplicationBundleMetadata] = [:]
    ) -> [InstalledApp] {
        let identifiers = identifiers ?? dynamicAppIdentifiers()

        var apps: [InstalledApp] = []
        for (index, bundleID) in identifiers.enumerated() {
            var lookupError: NSString?
            guard let containerPath = MCMActivateContainerPath(2, bundleID, false, &lookupError) else {
                let lookupDetail = lookupError.map { String($0) } ?? "no path"
                if index < 3 { log("mcm[\(index)]: \(bundleID) -> \(lookupDetail)") }
                continue
            }
            if index < 3 { log("mcm[\(index)]: \(bundleID) -> \(containerPath)") }

            let rawInfo = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
            let metadata = bundleMetadata[bundleID]
            apps.append(InstalledApp(
                bundleID: bundleID,
                name: AppDisplayNamePolicy.resolve(
                    bundleID: bundleID,
                    candidates: [metadata?.displayName, rawInfo["name"] as? String]
                ),
                containerPath: containerPath,
                version: rawInfo["version"] as? String ?? metadata?.version ?? "",
                icon: rawInfo["icon"] as? UIImage
            ))
        }
        log("browser: MCM resolved \(apps.count)/\(identifiers.count) app paths")
        return apps
    }

    // MARK: LaunchServices store discovery

    static func installedAppsFromMHACandidates(
        identifiers: [String],
        bundleMetadata: [String: ApplicationBundleMetadata] = [:],
        progress: (([InstalledApp]) -> Void)? = nil
    ) -> [InstalledApp] {
        guard !identifiers.isEmpty else {
            log("browser: MHA catalog returned no bundle candidates")
            return []
        }

        var apps: [InstalledApp] = []
        var lastProgressPublication = ProcessInfo.processInfo.systemUptime
        for (index, bundleID) in identifiers.enumerated() {
            var lookupError: NSString?
            guard let containerPath = MCMActivateContainerPath(
                2,
                bundleID,
                false,
                &lookupError
            ),
                  isApplicationContainerPath(containerPath) else {
                if index < 3 {
                    let detail = lookupError.map { String($0) } ?? "invalid app-data path"
                    log("mha-candidate[\(index)]: \(bundleID) -> \(detail)")
                }
                continue
            }

            let rawInfo = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
            let metadata = bundleMetadata[bundleID]
            apps.append(InstalledApp(
                bundleID: bundleID,
                name: AppDisplayNamePolicy.resolve(
                    bundleID: bundleID,
                    candidates: [metadata?.displayName, rawInfo["name"] as? String]
                ),
                containerPath: containerPath,
                version: rawInfo["version"] as? String ?? metadata?.version ?? "",
                icon: rawInfo["icon"] as? UIImage
            ))
            if apps.count <= 5 {
                log("browser: MHA-C2 resolved \(bundleID) -> \(containerPath)")
            }
            // Publish at most a few times per second. The old per-8-app callback
            // made SwiftUI repeatedly diff and redraw the whole list during scans.
            if apps.count.isMultiple(of: 32) {
                let now = ProcessInfo.processInfo.systemUptime
                if now - lastProgressPublication >= 0.35 {
                    lastProgressPublication = now
                    progress?(apps)
                }
            }
        }

        progress?(apps)
        log("browser: MHA-C2 resolved \(apps.count)/\(identifiers.count) bundle candidates")
        return apps
    }

    private static func applicationBundleMetadata(
        at rootPath: String,
        nested: Bool
    ) -> [ApplicationBundleMetadata] {
        let handle = grantContainerAccess(rootPath)
        defer {
            if handle >= 0 { bad_query_release(handle) }
        }

        let fileManager = FileManager.default
        guard let rootEntries = try? fileManager.contentsOfDirectory(atPath: rootPath) else {
            log("browser: app-bundle metadata unavailable root=\(rootPath) grant=\(handle)")
            return []
        }

        let bundlePaths: [String]
        if nested {
            bundlePaths = rootEntries.prefix(2_048).flatMap { entry -> [String] in
                guard UUID(uuidString: entry) != nil else { return [] }
                let containerPath = (rootPath as NSString).appendingPathComponent(entry)
                let children = (try? fileManager.contentsOfDirectory(atPath: containerPath)) ?? []
                return children.prefix(16).compactMap { child in
                    guard child.hasSuffix(".app") else { return nil }
                    return (containerPath as NSString).appendingPathComponent(child)
                }
            }
        } else {
            bundlePaths = rootEntries.prefix(2_048).compactMap { entry in
                guard entry.hasSuffix(".app") else { return nil }
                return (rootPath as NSString).appendingPathComponent(entry)
            }
        }

        return bundlePaths.compactMap { bundlePath in
            let infoPath = (bundlePath as NSString).appendingPathComponent("Info.plist")
            let infoSize = (try? fileManager.attributesOfItem(atPath: infoPath)[.size] as? NSNumber)?
                .int64Value ?? 0
            guard infoSize > 0, infoSize <= 2 * 1_024 * 1_024 else { return nil }
            guard let plistData = try? Data(contentsOf: URL(fileURLWithPath: infoPath)) else {
                return nil
            }
            return ApplicationBundleMetadataReader.metadata(
                from: plistData,
                localizedInfo: Bundle(path: bundlePath)?.localizedInfoDictionary
            )
        }
    }

    static func launchServicesStoreIdentifiers() -> [String] {
        var cachePaths: [String] = []
        var seenCachePaths = Set<String>()

        func addCachePath(_ rawPath: String) {
            let path = ContainerDiscoveryMerger.canonicalPath(rawPath)
            guard !path.isEmpty, seenCachePaths.insert(path).inserted else { return }
            cachePaths.append(path)
        }

        var leasedCachePaths = Set<String>()
        var serviceLookupError: NSString?
        if let servicePath = MCMActivateContainerPath(
            10,
            "com.apple.lsd",
            false,
            &serviceLookupError
        ) {
            let cachePath = (servicePath as NSString).appendingPathComponent("Library/Caches")
            addCachePath(cachePath)
            leasedCachePaths.insert(ContainerDiscoveryMerger.canonicalPath(cachePath))
        } else if shouldUseBadQuery {
            let detail = serviceLookupError.map { String($0) } ?? "no path"
            log("browser: MCM com.apple.lsd activation unavailable detail=\(detail)")
        }

        let traversedSystemDirectories = enumerateDirectoriesWithTraversalGrant(path: systemDataRoot)
        let systemDirectories = traversedSystemDirectories.isEmpty
            ? enumerateDirectories(path: systemDataRoot)
            : traversedSystemDirectories
        for directory in systemDirectories {
            // Attempt the raw metadata read even without a traversal grant:
            // it succeeds when the sandbox escape is active, which is the
            // only path left when MCM/bad_query grants are denied.
            guard readContainerMetadata(containerPath: directory)?.bundleID == "com.apple.lsd" else {
                continue
            }
            addCachePath((directory as NSString).appendingPathComponent("Library/Caches"))
        }

        // Older and Simulator layouts keep the same store outside the MCM
        // service-container layout. They are harmless fallbacks on device.
        addCachePath("/var/db/lsd")
        addCachePath("/var/mobile/Library/Caches")

        var identifiers: [String] = []
        var seenIdentifiers = Set<String>()
        let maximumCandidateCount = 65_536

        for cachePath in cachePaths where identifiers.count < maximumCandidateCount {
            let hasLease = leasedCachePaths.contains(
                ContainerDiscoveryMerger.canonicalPath(cachePath)
            )
            let handle: Int64
            if hasLease || !shouldUseBadQuery {
                handle = -1
            } else {
                handle = grantContainerAccess(cachePath)
                if handle < 0 {
                    log("browser: LaunchServices traversal grant failed \(cachePath) -> \(handle)")
                    continue
                }
            }
            defer {
                if handle >= 0 { bad_query_release(handle) }
            }

            let names = (try? FileManager.default.contentsOfDirectory(atPath: cachePath)) ?? []
            for name in names where identifiers.count < maximumCandidateCount {
                guard name.hasPrefix("com.apple.LaunchServices-"),
                      name.hasSuffix("-v2.csstore") else {
                    continue
                }
                let storePath = (cachePath as NSString).appendingPathComponent(name)
                guard let size = (try? FileManager.default.attributesOfItem(atPath: storePath)[.size]) as? NSNumber,
                      size.uint64Value > 0,
                      size.uint64Value <= 64 * 1_024 * 1_024,
                      let data = try? Data(contentsOf: URL(fileURLWithPath: storePath), options: .mappedIfSafe) else {
                    continue
                }
                let remaining = maximumCandidateCount - identifiers.count
                let extracted = LaunchServicesCandidateExtractor.identifiers(from: data, limit: remaining)
                for identifier in extracted where seenIdentifiers.insert(identifier).inserted {
                    identifiers.append(identifier)
                }
                log("browser: LaunchServices store \(name) bytes=\(data.count) candidates=\(identifiers.count)")
            }
        }

        log("browser: LaunchServices store total candidates=\(identifiers.count)")
        return identifiers
    }

    static func isApplicationContainerPath(_ path: String) -> Bool {
        if LegacyIOS14To16ContainerAccess.isLegacyIOSRange {
            return LegacyIOS14To16ContainerAccess.isApplicationContainerPath(path)
        }
        let canonicalRoot = ContainerDiscoveryMerger.canonicalPath(appDataRoot)
        let canonicalPath = ContainerDiscoveryMerger.canonicalPath(path)
        guard canonicalPath.hasPrefix(canonicalRoot + "/") else { return false }
        return UUID(uuidString: (canonicalPath as NSString).lastPathComponent) != nil
    }

    // MARK: Filesystem discovery

    static func enumerateDirectories(path: String, maxInode: Int64 = 2_000_000) -> [String] {
        let clean = path.hasSuffix("/") ? String(path.dropLast()) : path
        guard clean.hasPrefix("/") else { return [] }

        if let names = try? FileManager.default.contentsOfDirectory(atPath: clean), !names.isEmpty {
            return names.map { (clean as NSString).appendingPathComponent($0) }
        }

        // iOS 26/27: prefer WQBridge enumerate (dynamic inode limit, App Group
        // symlink swap, automatic grant). Pass maxInode=0 for auto-detection.
        if shouldUseBadQuery, ExploitSupportPolicy.worseQueryAvailable {
            if let wqDirs = WQBridgeEnumerate(clean, 0), !wqDirs.isEmpty {
                log("enumerate: WQBridge for \(clean) -> \(wqDirs.count) entries")
                return wqDirs
            }
        }

        var pathC = clean.utf8CString.map { Int8($0) }
        guard let result = bad_query_list(&pathC, maxInode) else {
            log("enumerate: NULL for \(clean)")
            return []
        }
        defer { free(result) }
        let list = String(cString: result).components(separatedBy: "\n").filter { !$0.isEmpty }
        if !list.isEmpty {
            log("enumerate: inode fallback for \(clean) -> \(list.count) entries")
        } else {
            log("enumerate: FileManager+inode unavailable for \(clean)")
        }
        return list
    }

    static func enumerateDirectoriesWithTraversalGrant(path: String) -> [String] {
        if !shouldUseBadQuery {
            if let names = try? FileManager.default.contentsOfDirectory(atPath: path), !names.isEmpty {
                return names.map { (path as NSString).appendingPathComponent($0) }
            }
            return enumerateDirectories(path: path)
        }

        // iOS 26/27: prefer WQBridge grant (App Group symlink swap).
        if ExploitSupportPolicy.worseQueryAvailable {
            WQBridgeGrant(path)
            if let names = try? FileManager.default.contentsOfDirectory(atPath: path), !names.isEmpty {
                return names.map { (path as NSString).appendingPathComponent($0) }
            }
            // Fall through to WQBridge enumerate with dynamic inode.
        }

        let handle = grantContainerAccess(path)
        if handle >= 0 {
            defer { bad_query_release(handle) }
            if let names = try? FileManager.default.contentsOfDirectory(atPath: path), !names.isEmpty {
                return names.map { (path as NSString).appendingPathComponent($0) }
            }
        } else {
            log("browser: root traversal grant failed \(path) -> \(handle)")
        }

        return enumerateDirectories(path: path)
    }

    static func readContainerMetadata(containerPath: String) -> ContainerMetadata? {
        let metadataPath = metadataPath(for: containerPath)

        var data: Data?
        if let fd = fopen(metadataPath, "r") {
            var buffer = [UInt8](repeating: 0, count: 65536)
            var bytes: [UInt8] = []
            while true {
                let n = fread(&buffer, 1, buffer.count, fd)
                if n <= 0 { break }
                bytes.append(contentsOf: buffer[0..<n])
            }
            fclose(fd)
            if !bytes.isEmpty { data = Data(bytes) }
        }
        if data == nil { data = try? Data(contentsOf: URL(fileURLWithPath: metadataPath)) }

        // iOS 26/27: fopen and Data(contentsOf:) may fail with EPERM
        // when the metadata plist is root-only (0600). Use WQBridge to
        // grant access and read it via worse_query.
        if data == nil, ExploitSupportPolicy.worseQueryAvailable {
            WQBridgeGrantAncestors(metadataPath)
            if let wqData = WQBridgeReadFile(metadataPath, 65536, nil) {
                data = wqData
            }
        }

        guard let validData = data,
              let plist = try? PropertyListSerialization.propertyList(from: validData, options: [], format: nil) as? [String: Any] else {
            return nil
        }

        let bundleID = plist["MCMMetadataIdentifier"] as? String ?? ""
        var displayName = ""
        if let info = plist["MCMMetadataInfo"] as? [String: Any] {
            displayName = (info["CFBundleDisplayName"] as? String) ?? (info["CFBundleName"] as? String) ?? ""
        }
        return ContainerMetadata(bundleID: bundleID, displayName: displayName)
    }

    static func metadataPath(for containerPath: String) -> String {
        (containerPath as NSString).appendingPathComponent(
            ".com.apple.mobile_container_manager.metadata.plist"
        )
    }

    static func grantContainerAccess(_ containerPath: String) -> Int64 {
        guard shouldUseBadQuery else { return -1 }
        let clean = containerPath.hasSuffix("/") ? String(containerPath.dropLast()) : containerPath

        // iOS 26/27: prefer WQBridge grant (App Group Caches symlink swap).
        if ExploitSupportPolicy.worseQueryAvailable {
            if WQBridgeGrant(clean) {
                return Int64(BAD_QUERY_SYNTHETIC_HANDLE)
            }
        }

        var pathC = clean.utf8CString.map { Int8($0) }
        return bad_query(&pathC, true, nil, false)
    }

    static func containersFromFilesystem() -> [InstalledApp] {
        let grantedDirectories = enumerateDirectoriesWithTraversalGrant(path: appDataRoot)
        let dirs: [String]
        if grantedDirectories.isEmpty {
            dirs = enumerateDirectories(path: appDataRoot)
            log("browser: filesystem root=\(appDataRoot) inode fallback enumerated \(dirs.count) containers")
        } else {
            dirs = grantedDirectories
            log("browser: filesystem root=\(appDataRoot) traversal enumerated \(dirs.count) containers")
        }
        let apps = dirs.compactMap { dir -> InstalledApp? in
            let uuid = (dir as NSString).lastPathComponent
            guard UUID(uuidString: uuid) != nil else { return nil }

            // iOS 26/27: use WQBridge container label for fast, reliable
            // bundle-ID identification without reading metadata plists.
            if ExploitSupportPolicy.worseQueryAvailable,
               let label = WQBridgeContainerLabel(dir) {
                let bundleID = label.trimmingCharacters(in: .whitespacesAndNewlines)
                if ContainerBundleCandidateResolver.isValidBundleIdentifier(bundleID),
                   !bundleID.hasPrefix("systemgroup.") {
                    let displayName = WQBridgeDisplayName(bundleID) ?? ""
                    return InstalledApp(
                        bundleID: bundleID,
                        name: displayName.isEmpty ? bundleID : displayName,
                        containerPath: dir,
                        version: "",
                        icon: nil
                    )
                }
            }

            let fallback = ContainerIdentityResolver.fallbackIdentity(containerPath: dir)
            return InstalledApp(
                bundleID: fallback.bundleID,
                name: fallback.displayName,
                containerPath: dir,
                version: "",
                icon: nil
            )
        }
        log("browser: filesystem accepted \(apps.count)/\(dirs.count) app containers")
        return apps
    }

    static func inferredApp(
        for fallback: InstalledApp,
        knownAppsByBundleID: [String: InstalledApp],
        launchServicesIdentifiers: Set<String>
    ) -> InstalledApp? {
        guard UUID(uuidString: fallback.bundleID) != nil else { return fallback }

        // iOS 26/27: Try WQBridge container label (xattr + identity attribute +
        // container_query map + LaunchServices csstore). This is the most
        // reliable method on iOS 27 where metadata plists are root-only.
        if ExploitSupportPolicy.worseQueryAvailable {
            if let label = WQBridgeContainerLabel(fallback.containerPath) {
                let bundleID = label.trimmingCharacters(in: .whitespacesAndNewlines)
                if ContainerBundleCandidateResolver.isValidBundleIdentifier(bundleID),
                   !bundleID.hasPrefix("systemgroup.") {
                    let displayName = WQBridgeDisplayName(bundleID) ?? ""
                    let info = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
                    let resolvedName = displayName.isEmpty
                        ? (info["name"] as? String ?? bundleID)
                        : displayName
                    return InstalledApp(
                        bundleID: bundleID,
                        name: resolvedName,
                        containerPath: fallback.containerPath,
                        version: info["version"] as? String ?? "",
                        icon: info["icon"] as? UIImage
                    )
                }
            }
        }

        // Read the MCM metadata plist directly. With the sandbox escape
        // active the raw read succeeds even when every MCM/bad_query grant
        // is denied; without it the read simply fails and we fall through.
        if let metadata = readContainerMetadata(containerPath: fallback.containerPath) {
            let bundleID = metadata.bundleID.trimmingCharacters(in: .whitespacesAndNewlines)
            if ContainerBundleCandidateResolver.isValidBundleIdentifier(bundleID),
               !bundleID.hasPrefix("systemgroup.") {
                let info = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
                let resolvedName = metadata.displayName.isEmpty
                    ? (info["name"] as? String ?? bundleID)
                    : metadata.displayName
                return InstalledApp(
                    bundleID: bundleID,
                    name: resolvedName,
                    containerPath: fallback.containerPath,
                    version: info["version"] as? String ?? "",
                    icon: info["icon"] as? UIImage
                )
            }
        }

        let handle = grantContainerAccess(fallback.containerPath)
        defer {
            if handle >= 0 { bad_query_release(handle) }
        }

        let libraryPath = (fallback.containerPath as NSString).appendingPathComponent("Library")
        let savedStatePath = (libraryPath as NSString).appendingPathComponent("Saved Application State")
        let preferencesPath = (libraryPath as NSString).appendingPathComponent("Preferences")
        let savedStates = (try? FileManager.default.contentsOfDirectory(atPath: savedStatePath)) ?? []
        let preferences = (try? FileManager.default.contentsOfDirectory(atPath: preferencesPath)) ?? []
        let strongCandidates = ContainerBundleCandidateResolver.candidates(
            savedStateNames: savedStates,
            preferenceFileNames: []
        )
        let candidates = ContainerBundleCandidateResolver.candidates(
            savedStateNames: savedStates,
            preferenceFileNames: preferences
        )

        func resolvedApp(from candidates: [String], source: String) -> InstalledApp? {
            for bundleID in candidates {
                if let known = knownAppsByBundleID[bundleID] {
                    return InstalledApp(
                        bundleID: bundleID,
                        name: known.name,
                        containerPath: fallback.containerPath,
                        version: known.version,
                        icon: known.icon
                    )
                }

                let info = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
                guard info["found"] as? Bool == true else { continue }
                return InstalledApp(
                    bundleID: bundleID,
                    name: info["name"] as? String ?? bundleID,
                    containerPath: fallback.containerPath,
                    version: info["version"] as? String ?? "",
                    icon: info["icon"] as? UIImage
                )
            }

            guard let bundleID = ContainerBundleCandidateResolver.confirmedCandidate(
                candidates: candidates,
                launchServicesIdentifiers: launchServicesIdentifiers
            ) else {
                return nil
            }
            let uuid = (fallback.containerPath as NSString).lastPathComponent
            log("browser: content+LaunchServices confirmed \(uuid) -> \(bundleID) source=\(source)")
            return InstalledApp(
                bundleID: bundleID,
                name: bundleID,
                containerPath: fallback.containerPath,
                version: "",
                icon: nil
            )
        }

        if let app = resolvedApp(from: candidates, source: "state/preferences") {
            return app
        }
        if let bundleID = strongCandidates.first {
            return InstalledApp(
                bundleID: bundleID,
                name: bundleID,
                containerPath: fallback.containerPath,
                version: "",
                icon: nil
            )
        }

        let artifactPaths = [
            (libraryPath as NSString).appendingPathComponent("SplashBoard/Snapshots"),
            (libraryPath as NSString).appendingPathComponent("Caches/Snapshots"),
            (libraryPath as NSString).appendingPathComponent("Cookies"),
            (libraryPath as NSString).appendingPathComponent("WebKit")
        ]
        let artifactNames = artifactPaths.flatMap {
            (try? FileManager.default.contentsOfDirectory(atPath: $0)) ?? []
        }
        let artifactCandidates = ContainerBundleCandidateResolver.candidates(
            savedStateNames: [],
            preferenceFileNames: [],
            artifactNames: artifactNames
        )
        if let app = resolvedApp(from: artifactCandidates, source: "artifacts") {
            return app
        }

        let uuid = (fallback.containerPath as NSString).lastPathComponent
        let preview = (candidates + artifactCandidates).prefix(6).joined(separator: ",")
        log("browser: unresolved \(uuid) metadata=unavailable savedStates=\(savedStates.count) preferences=\(preferences.count) artifacts=\(artifactNames.count) candidates=[\(preview)]")
        return nil
    }

    static func inferUnidentifiedApps(
        in apps: [InstalledApp],
        knownApps: [InstalledApp],
        launchServicesIdentifiers: Set<String> = []
    ) -> [InstalledApp] {
        let knownByBundleID = Dictionary(knownApps.map { ($0.bundleID, $0) }, uniquingKeysWith: { first, _ in first })
        var inferredCount = 0
        let result = apps.enumerated().map { index, app -> InstalledApp in
            guard UUID(uuidString: app.bundleID) != nil,
                  let inferred = autoreleasepool(invoking: {
                      inferredApp(
                        for: app,
                        knownAppsByBundleID: knownByBundleID,
                        launchServicesIdentifiers: launchServicesIdentifiers
                      )
                  }) else {
                return app
            }
            inferredCount += 1
            if inferredCount <= 5 {
                log("browser: inferred \((app.containerPath as NSString).lastPathComponent) -> \(inferred.bundleID)")
            }
            return inferred
        }
        let unresolvedCount = result.filter { UUID(uuidString: $0.bundleID) != nil }.count
        log("browser: inferred identities for \(inferredCount)/\(apps.count) merged containers; unresolved=\(unresolvedCount)")
        return result
    }

    // MARK: File browsing

    static func listFiles(at path: String) -> [FileEntry] {
        let fm = FileManager.default
        var items = try? fm.contentsOfDirectory(atPath: path)
        if items == nil, ExploitSupportPolicy.worseQueryAvailable {
            _ = WQBridgeGrantAncestors(path)
            items = try? fm.contentsOfDirectory(atPath: path)
            if items == nil {
                items = WQBridgeListDirectory(path, nil)
            }
        }
        guard let items else {
            log("listFiles: FAILED for \(path) errno=\(errno)")
            return []
        }
        var entries: [FileEntry] = []
        for item in items {
            if item.hasPrefix(".") { continue }
            let full = (path as NSString).appendingPathComponent(item)
            if let attributes = try? fm.attributesOfItem(atPath: full) {
                // Never expose symbolic links as folders/files in the browser: resolving a
                // directory link could navigate outside the selected application container.
                if let itemType = attributes[.type] as? FileAttributeType,
                   itemType == .typeSymbolicLink {
                    continue
                }
                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: full, isDirectory: &isDir) else { continue }
                let size = isDir.boolValue
                    ? -1
                    : (attributes[.size] as? NSNumber)?.int64Value ?? 0
                entries.append(
                    FileEntry(
                        name: item,
                        path: full,
                        isDirectory: isDir.boolValue,
                        size: size,
                        modifiedAt: attributes[.modificationDate] as? Date
                    )
                )
            } else if ExploitSupportPolicy.worseQueryAvailable {
                var st = stat()
                guard WQBridgeStatFile(full, &st) else { continue }
                let mode = st.st_mode & S_IFMT
                guard mode != S_IFLNK else { continue }
                let isDirectory = (mode == S_IFDIR)
                let size = isDirectory ? -1 : Int64(st.st_size)
                let modifiedAt = Date(timeIntervalSince1970: TimeInterval(st.st_mtimespec.tv_sec))
                entries.append(
                    FileEntry(
                        name: item,
                        path: full,
                        isDirectory: isDirectory,
                        size: size,
                        modifiedAt: modifiedAt
                    )
                )
            }
        }
        return entries.sorted {
            if $0.isDirectory != $1.isDirectory { return $0.isDirectory }
            return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
    }

    static func readTextFile(at path: String, limit: Int = 200_000) -> String {
        var data = try? Data(contentsOf: URL(fileURLWithPath: path))
        if data == nil, ExploitSupportPolicy.worseQueryAvailable {
            _ = WQBridgeGrantAncestors(path)
            data = try? Data(contentsOf: URL(fileURLWithPath: path))
            if data == nil {
                data = WQBridgeReadFile(path, UInt(max(limit, 1) + 1), nil)
            }
        }
        guard let data else {
            return "Unable to read file."
        }
        let truncated = data.prefix(limit)
        if let text = String(data: truncated, encoding: .utf8) {
            return data.count > limit ? text + "\n… [truncated]" : text
        }
        if let text = String(data: truncated, encoding: .utf16) {
            return data.count > limit ? text + "\n… [truncated]" : text
        }
        return "Binary data (\(data.count) bytes) — not text."
    }
}
