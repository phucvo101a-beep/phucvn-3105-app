import SwiftUI
import UIKit
import UniformTypeIdentifiers

private enum PatchPackagePickerPolicy {
    static let packageType = UTType(filenameExtension: "3105") ?? .data
    static let allowedContentTypes: [UTType] = [packageType, .data]
    static let copiesSelectedDocument = true
}

private enum WallpaperPackagePickerPolicy {
    static let packageType = UTType(filenameExtension: "tendies") ?? .data
    static let allowedContentTypes: [UTType] = [packageType, .data]
}

struct PatchProjectsView: View {
    @Environment(\.appLanguage) private var language
    @EnvironmentObject private var draftCoordinator: PatchDraftCoordinator
    @EnvironmentObject private var store: PatchProjectStore
    @State private var showCreate = false
    @State private var showImporter = false
    @State private var showWallpaperImporter = false
    @State private var showCleaner = false
    @StateObject private var proxyManager = ProxyManager.shared
    @ObservedObject private var keyAuth = KeyAuthManager.shared
    @State private var selectedModCategory: ProxyModCategory = .aim
    @Namespace private var modCategoryNamespace
    @State private var showProxyManager = false
    @State private var showRestoreAllConfirm = false
    @State private var isRestoringAll = false
    @State private var restoreAllFeedback: RestoreAllFeedback?
    @State private var receiptRevision = 0
    @State private var wallpaperPackages: [WallpaperStagedPackage] = []
    @State private var wallpaperImportFeedback: WallpaperImportFeedback?
    @State private var wallpaperPendingDeletion: WallpaperStagedPackage?
    @State private var isImportingWallpapers = false
    @State private var showSimulatedWallpaperDetail = false
    @State private var simulatedWallpaperDetailGate = OneShotPresentationGate()
    let isActive: Bool
    let onOpenSettings: () -> Void
    let onOpenLogs: () -> Void

    private var allProjectItems: [PatchLibraryItem] {
        let presetIDs = Set(ProxyModPreset.presets.map { $0.id })
        return store.items.filter { !presetIDs.contains($0.id) }
    }

    private var allWallpaperPackages: [WallpaperStagedPackage] { wallpaperPackages }

    private var hasLocalContent: Bool {
        !store.items.isEmpty || !wallpaperPackages.isEmpty
    }

    init(
        isActive: Bool = true,
        onOpenSettings: @escaping () -> Void = {},
        onOpenLogs: @escaping () -> Void = {}
    ) {
        self.isActive = isActive
        self.onOpenSettings = onOpenSettings
        self.onOpenLogs = onOpenLogs
#if targetEnvironment(simulator)
        _showCreate = State(
            initialValue: ProcessInfo.processInfo.arguments.contains("--simulate-patch-editor")
        )
#endif
    }

    var body: some View {
        CompatNavigationStack {
            ScrollView(showsIndicators: false) {
                VStack(alignment: .leading, spacing: 14) {
                    projectsHeader

                    if !hasLocalContent && (store.isBusy || isImportingWallpapers) {
                        loadingState
                    } else if !hasLocalContent {
                        emptyState
                    } else {
                        if !allProjectItems.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                StudioEyebrow(text: language.text("patch.title"))
                                    .padding(.horizontal, 2)
                                projectsGroupedCard
                            }
                        }
                        if !allWallpaperPackages.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                StudioEyebrow(text: language.text("tab.wallpapers"))
                                    .padding(.horizontal, 2)
                                wallpapersGroupedCard
                            }
                        }
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        StudioEyebrow(text: language.text("repository.utilities"))
                            .padding(.horizontal, 2)
                        utilitiesBentoRow
                        restoreAllDefaultsButton
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        let categoryPresets = ProxyModPreset.presets(for: selectedModCategory)
                        let hasMaintenance = categoryPresets.contains {
                            keyAuth.presetStatus(for: $0.fileName)?.isMaintenance == true
                        }

                        HStack(spacing: 8) {
                            StudioEyebrow(text: "PROXY • \(selectedModCategory.title)")
                            Spacer(minLength: 4)
                            HStack(spacing: 6) {
                                PulseLED(color: hasMaintenance ? Color.orange : AppTheme.success, size: 6, isAnimated: isActive && !hasMaintenance)
                                Text(hasMaintenance ? "Có gói bảo trì" : "Tất cả ổn định")
                                    .font(.system(size: 10, weight: .bold, design: .rounded))
                                    .compatForegroundStyle(hasMaintenance ? Color.orange : AppTheme.success)
                            }
                            .padding(.horizontal, 9)
                            .padding(.vertical, 5)
                            .compatMaterialBackground(.ultraThin, in: Capsule())
                            .compatOverlay { Capsule().fill((hasMaintenance ? Color.orange : AppTheme.success).opacity(0.08)) }
                            .compatOverlay { Capsule().strokeBorder((hasMaintenance ? Color.orange : AppTheme.success).opacity(0.28), lineWidth: 0.75) }
                        }
                        .padding(.horizontal, 2)

                        modCategoryBar

                        if categoryPresets.isEmpty {
                            emptyModCategoryCard(for: selectedModCategory)
                                .padding(14)
                                .compatBackground(DevUIStyle.cardBase, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                                .compatOverlay { SpecularRimBorder(cornerRadius: 20) }
                        } else {
                            let gridColumns = [
                                GridItem(.flexible(), spacing: 10),
                                GridItem(.flexible(), spacing: 10)
                            ]
                            LazyVGrid(columns: gridColumns, spacing: 10) {
                                ForEach(Array(categoryPresets.enumerated()), id: \.element.id) { index, mod in
                                    NavigationLink(destination:
                                        ProxyModPresetDetailView(mod: mod, onModified: {
                                            receiptRevision &+= 1
                                        })
                                    ) {
                                        tacticalModuleCard(mod, index: index, revision: receiptRevision)
                                    }
                                    .buttonStyle(TactileButtonStyle(cornerRadius: 20))
                                }
                            }
                        }
                    }
                }
                .frame(maxWidth: 760)
                .frame(maxWidth: .infinity)
                .padding(.horizontal, AppTheme.pageInset)
                .padding(.top, 10)
                .padding(.bottom, 92)
            }
            .compatScrollIndicatorsHidden()
            .compatScrollDismissesKeyboard(.interactively)
            .compatBackground { AppPageBackground() }
            .navigationTitle("")
            .navigationBarTitleDisplayMode(.inline)
            .compatNavigationBarBackground(AppTheme.pageBackground.opacity(0.92), visibility: .visible)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Menu {
                        Button {
                            showCreate = true
                        } label: {
                            Label(language.text("patch.new"), systemImage: "doc.badge.plus")
                        }
                        Button {
                            showImporter = true
                        } label: {
                            Label(language.text("patch.import"), systemImage: "square.and.arrow.down")
                        }
                        Button {
                            showWallpaperImporter = true
                        } label: {
                            Label(
                                language.text("wallpaper.import"),
                                systemImage: "photo.badge.plus"
                            )
                        }
                    } label: {
                        if store.isBusy || isImportingWallpapers {
                            ProgressView()
                        } else {
                            Image(systemName: "plus")
                        }
                    }
                    .disabled(store.isBusy || isImportingWallpapers)
                    .accessibilityLabel(language.text("patch.add"))
                }
                AppUtilityToolbar(
                    language: language,
                    onOpenSettings: onOpenSettings,
                    onOpenLogs: onOpenLogs
                )
            }
            .sheet(isPresented: $showImporter) {
                FileDocumentPicker(
                    allowedContentTypes: PatchPackagePickerPolicy.allowedContentTypes,
                    copiesSelectedDocument: PatchPackagePickerPolicy.copiesSelectedDocument,
                    allowsMultipleSelection: false,
                    onSelection: { result in
                        showImporter = false
                        if case .success(let urls) = result, let url = urls.first {
                            store.importPackage(at: url)
                        }
                    },
                    onCancel: {
                        showImporter = false
                    }
                )
                .ignoresSafeArea()
            }
            .sheet(isPresented: $showCreate) {
                PatchProjectEditorView(
                    existingProject: nil,
                    passwordIsProtected: false
                ) { project, password in
                    store.create(project: project, password: password)
                }
            }
            .sheet(isPresented: $showCleaner) {
                CleanerView()
            }
            .sheet(isPresented: $showProxyManager) {
                ProxyManagerView()
            }
            .sheet(item: $draftCoordinator.request) { request in
                PatchProjectEditorView(
                    existingProject: nil,
                    passwordIsProtected: false,
                    initialDraft: request.draft
                ) { project, password in
                    store.create(project: project, password: password)
                    draftCoordinator.clear()
                }
            }
            .sheet(isPresented: $showWallpaperImporter) {
                FileDocumentPicker(
                    allowedContentTypes: WallpaperPackagePickerPolicy.allowedContentTypes,
                    copiesSelectedDocument: true,
                    allowsMultipleSelection: true,
                    onSelection: { result in
                        showWallpaperImporter = false
                        if case .success(let urls) = result, !urls.isEmpty {
                            importWallpaperPackages(urls)
                        }
                    },
                    onCancel: {
                        showWallpaperImporter = false
                    }
                )
                .ignoresSafeArea()
            }
            .alert(item: $wallpaperImportFeedback) { feedback in
                Alert(
                    title: Text(language.text(feedback.titleKey)),
                    message: Text(feedback.message),
                    dismissButton: .default(Text(language.text("common.ok")))
                )
            }
            .alert(item: $wallpaperPendingDeletion) { package in
                Alert(
                    title: Text(language.text("wallpaper.delete_title")),
                    message: Text(language.text(
                        "wallpaper.delete_message",
                        package.displayName
                    )),
                    primaryButton: .destructive(
                        Text(language.text("common.delete"))
                    ) {
                        deleteWallpaperPackage(package)
                    },
                    secondaryButton: .cancel(Text(language.text("common.cancel")))
                )
            }
            .onAppear {
                reloadWallpaperPackages()
                consumeExternalImport()
                let presetIDs = ProxyModPreset.presets.map { $0.id }
                DispatchQueue.global(qos: .userInitiated).async {
                    DevicePatchService.preloadReceipts(for: presetIDs)
                    DispatchQueue.main.async {
                        receiptRevision &+= 1
                    }
                }
#if targetEnvironment(simulator)
                if ProcessInfo.processInfo.arguments.contains(
                    "--simulate-wallpaper-detail"
                ), !wallpaperPackages.isEmpty,
                   simulatedWallpaperDetailGate.claim() {
                    DispatchQueue.main.async {
                        showSimulatedWallpaperDetail = true
                    }
                }
#endif
            }
            .compatNavigationDestination(isPresented: $showSimulatedWallpaperDetail) {
                if let package = wallpaperPackages.first {
                    InstalledWallpaperPackageDetailView(
                        package: package,
                        onApplied: reloadWallpaperPackages
                    )
                }
            }
            .onChange(of: draftCoordinator.importRequest?.id) { _ in
                consumeExternalImport()
            }
            .compatConfirmationDialog(
                "Khôi phục tất cả về mặc định?",
                isPresented: $showRestoreAllConfirm,
                titleVisibility: .visible,
                message: "Thao tác này sẽ hoàn tác mọi bản mod đang bật và ghi đè lại 3 file gốc mặc định vào Free Fire (FFVN), kể cả khi trước đó chưa bật mod nào.",
                actions: [
                    CompatActionItem("Khôi phục tất cả ngay", role: .destructive) {
                        performRestoreAllToDefaults()
                    },
                    CompatActionItem("Huỷ", role: .cancel)
                ]
            )
            .alert(item: $restoreAllFeedback) { feedback in
                Alert(
                    title: Text(feedback.title),
                    message: Text(feedback.message),
                    dismissButton: .default(Text("OK"))
                )
            }
        }
    }

    private func performRestoreAllToDefaults() {
        guard !isRestoringAll else { return }
        isRestoringAll = true
        Task.detached(priority: .userInitiated) {
            do {
                let summary = try DevicePatchService.restoreAllToDefaults()
                await MainActor.run {
                    isRestoringAll = false
                    receiptRevision &+= 1
                    store.reload()
                    restoreAllFeedback = RestoreAllFeedback(
                        title: "Khôi phục mặc định thành công",
                        message: "Đã đưa \(summary.restoredDefaultFiles) file gốc về mặc định cho Free Fire (hoàn tác \(summary.restoredReceipts) bản mod đang bật)."
                    )
                }
            } catch let error as PatchPackageError {
                await MainActor.run {
                    isRestoringAll = false
                    receiptRevision &+= 1
                    let detail: String
                    switch error {
                    case .targetAppUnavailable:
                        detail = "Không tìm thấy game Free Fire (FFVN) trên thiết bị!"
                    case .targetAppAccessDenied(_, let msg):
                        detail = msg
                    default:
                        detail = error.localizedDescription
                    }
                    restoreAllFeedback = RestoreAllFeedback(
                        title: "Khôi phục thất bại",
                        message: detail
                    )
                }
            } catch {
                await MainActor.run {
                    isRestoringAll = false
                    receiptRevision &+= 1
                    restoreAllFeedback = RestoreAllFeedback(
                        title: "Khôi phục thất bại",
                        message: error.localizedDescription
                    )
                }
            }
        }
    }

    private func consumeExternalImport() {
        guard let request = draftCoordinator.importRequest else { return }
        draftCoordinator.clearImport()
        store.importPackage(from: request.source)
    }

    private var projectsHeader: some View {
        HStack(spacing: 12) {
            AppRowIcon(systemName: "square.stack.3d.up.fill", tint: AppTheme.accent, symbolSize: 22, frameSize: 28)
            VStack(alignment: .leading, spacing: 3) {
                StudioEyebrow(text: "THƯ VIỆN CỦA TÔI")
                Text("Dự án của tôi")
                    .font(.system(size: 24, weight: .bold, design: .rounded))
                    .tracking(-0.5)
                    .compatForegroundStyle(Color.white)
                Text("Tạo mới, nhập và quản lý gói dự án")
                    .font(.system(size: 10.5, weight: .medium))
                    .compatForegroundStyle(AppTheme.subduedText)
            }
            Spacer(minLength: 4)
            Text(String(format: "%02d", store.items.count + wallpaperPackages.count))
                .font(.system(size: 12, weight: .bold, design: .monospaced))
                .compatForegroundStyle(AppTheme.accent)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .compatBackground(DevUIStyle.recessedSlot, in: Capsule())
                .compatOverlay { Capsule().strokeBorder(Color.white.opacity(0.10), lineWidth: 0.75) }
        }
    }

    private var projectsGroupedCard: some View {
        VStack(spacing: 0) {
            ForEach(Array(allProjectItems.enumerated()), id: \.element.id) { index, item in
                HStack(spacing: 8) {
                    itemRow(item)
                        .padding(.vertical, 10)
                    CompatRoleButton(role: .destructive) {
                        DevHaptics.light()
                        store.delete(item)
                    } label: {
                        Image(systemName: "trash")
                            .font(.system(size: 13, weight: .medium))
                            .compatForegroundStyle(AppTheme.subduedText.opacity(0.75))
                            .frame(width: 28, height: 28)
                    }
                    .buttonStyle(TactileButtonStyle(cornerRadius: 10, showRimHighlight: false))
                    .accessibilityLabel(language.text("common.delete"))
                }
                .padding(.horizontal, 14)
                .contextMenu {
                    CompatRoleButton(role: .destructive) {
                        store.delete(item)
                    } label: {
                        Label(language.text("common.delete"), systemImage: "trash")
                    }
                }

                if index < allProjectItems.count - 1 {
                    Rectangle()
                        .fill(Color.white.opacity(0.08))
                        .frame(height: 0.5)
                        .padding(.leading, 50)
                }
            }
        }
        .compatBackground(DevUIStyle.cardBase, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
        .compatOverlay { SpecularRimBorder(cornerRadius: 20) }
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
    }

    private var wallpapersGroupedCard: some View {
        VStack(spacing: 0) {
            ForEach(Array(allWallpaperPackages.enumerated()), id: \.element.id) { index, package in
                HStack(spacing: 8) {
                    NavigationLink(destination:
                        InstalledWallpaperPackageDetailView(
                            package: package,
                            onApplied: reloadWallpaperPackages
                        )
                    ) {
                        HStack(spacing: 12) {
                            wallpaperRow(package)
                            Spacer(minLength: 4)
                            Image(systemName: "chevron.right")
                                .font(.system(size: 11, weight: .semibold))
                                .compatForegroundStyle(AppTheme.subduedText.opacity(0.75))
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(TactileButtonStyle(cornerRadius: 12, showRimHighlight: false))

                    CompatRoleButton(role: .destructive) {
                        DevHaptics.light()
                        wallpaperPendingDeletion = package
                    } label: {
                        Image(systemName: "trash")
                            .font(.system(size: 13, weight: .medium))
                            .compatForegroundStyle(AppTheme.subduedText.opacity(0.75))
                            .frame(width: 28, height: 28)
                    }
                    .buttonStyle(TactileButtonStyle(cornerRadius: 10, showRimHighlight: false))
                    .accessibilityLabel(language.text("common.delete"))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .contextMenu {
                    CompatRoleButton(role: .destructive) {
                        wallpaperPendingDeletion = package
                    } label: {
                        Label(language.text("common.delete"), systemImage: "trash")
                    }
                }

                if index < allWallpaperPackages.count - 1 {
                    Rectangle()
                        .fill(Color.white.opacity(0.08))
                        .frame(height: 0.5)
                        .padding(.leading, 50)
                }
            }
        }
        .compatBackground(DevUIStyle.cardBase, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
        .compatOverlay { SpecularRimBorder(cornerRadius: 20) }
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
    }

    private func wallpaperRow(_ package: WallpaperStagedPackage) -> some View {
        HStack(spacing: 12) {
            AppRowIcon(systemName: wallpaperSymbol, frameSize: 24)
            VStack(alignment: .leading, spacing: 3) {
                Text(package.displayName)
                    .font(.system(size: 14, weight: .semibold, design: .rounded))
                    .compatForegroundStyle(Color.white)
                    .lineLimit(1)
                InstalledContentKindBadge(kind: .wallpaper, language: language)
                Text(language.text(
                    "wallpaper.package_summary",
                    Int64(package.payload.descriptors.count),
                    ByteCountFormatter.string(
                        fromByteCount: package.payload.totalBytes,
                        countStyle: .file
                    )
                ))
                .font(.system(size: 11))
                .compatForegroundStyle(AppTheme.subduedText)
            }
        }
    }

    private var utilitiesBentoRow: some View {
        HStack(spacing: 10) {
            Button {
                DevHaptics.light()
                showCleaner = true
            } label: {
                HStack(spacing: 11) {
                    AppRowIcon(systemName: "sparkles", tint: AppTheme.accent, symbolSize: 19, frameSize: 24)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(language.text("tab.cleaner"))
                            .font(.system(size: 13.5, weight: .bold, design: .rounded))
                            .compatForegroundStyle(Color.white)
                            .lineLimit(1)
                        Text("Quét tệp tạm")
                            .font(.system(size: 10.5, weight: .medium))
                            .compatForegroundStyle(AppTheme.subduedText)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 2)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .compatForegroundStyle(AppTheme.subduedText.opacity(0.65))
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 12)
                .frame(maxWidth: .infinity, minHeight: 68, maxHeight: 72, alignment: .leading)
                .compatBackground(DevUIStyle.cardBase, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                .compatOverlay { SpecularRimBorder(cornerRadius: 18) }
            }
            .buttonStyle(TactileButtonStyle(cornerRadius: 18))

            Button {
                DevHaptics.light()
                showProxyManager = true
            } label: {
                HStack(spacing: 11) {
                    AppRowIcon(
                        systemName: "network",
                        tint: proxyManager.isEnabled ? AppTheme.success : AppTheme.accent,
                        symbolSize: 19,
                        frameSize: 24
                    )
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 5) {
                            Text("Cấu hình Proxy")
                                .font(.system(size: 13.5, weight: .bold, design: .rounded))
                                .compatForegroundStyle(Color.white)
                                .lineLimit(1)
                            if proxyManager.isEnabled {
                                PulseLED(color: AppTheme.success, size: 5)
                            }
                        }
                        Text(proxyManager.isEnabled ? "\(proxyManager.host):\(proxyManager.port)" : "Giảm ping & vượt")
                            .font(.system(size: 10.5, weight: .medium, design: proxyManager.isEnabled ? .monospaced : .default))
                            .compatForegroundStyle(proxyManager.isEnabled ? AppTheme.success : AppTheme.subduedText)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 2)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .compatForegroundStyle(AppTheme.subduedText.opacity(0.65))
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 12)
                .frame(maxWidth: .infinity, minHeight: 68, maxHeight: 72, alignment: .leading)
                .compatBackground(DevUIStyle.cardBase, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                .compatOverlay {
                    SpecularRimBorder(
                        cornerRadius: 18,
                        color: proxyManager.isEnabled ? AppTheme.success : .white,
                        topOpacity: proxyManager.isEnabled ? 0.30 : 0.18
                    )
                }
            }
            .buttonStyle(TactileButtonStyle(cornerRadius: 18))
        }
    }

    private var restoreAllDefaultsButton: some View {
        Button {
            DevHaptics.light()
            showRestoreAllConfirm = true
        } label: {
            HStack(spacing: 12) {
                AppRowIcon(
                    systemName: "arrow.uturn.backward.circle.fill",
                    tint: AppTheme.danger,
                    symbolSize: 19,
                    frameSize: 24
                )
                VStack(alignment: .leading, spacing: 2) {
                    Text("Khôi phục tất cả về mặc định")
                        .font(.system(size: 13.5, weight: .bold, design: .rounded))
                        .compatForegroundStyle(Color.white)
                        .lineLimit(1)
                    Text("Đưa toàn bộ về 3 file gốc (kể cả chưa bật mod)")
                        .font(.system(size: 10.5, weight: .medium))
                        .compatForegroundStyle(AppTheme.subduedText)
                        .lineLimit(1)
                }
                Spacer(minLength: 4)
                if isRestoringAll {
                    ProgressView()
                        .compatProgressTint(AppTheme.danger)
                } else {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .compatForegroundStyle(AppTheme.subduedText.opacity(0.65))
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .compatBackground(DevUIStyle.cardBase, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            .compatOverlay {
                SpecularRimBorder(
                    cornerRadius: 18,
                    color: AppTheme.danger,
                    topOpacity: 0.25,
                    midOpacity: 0.08,
                    bottomOpacity: 0.02
                )
            }
        }
        .buttonStyle(TactileButtonStyle(cornerRadius: 18))
        .disabled(isRestoringAll)
    }

    private var modCategoryBar: some View {
        HStack(spacing: 3) {
            ForEach(ProxyModCategory.allCases) { category in
                let isSelected = (selectedModCategory == category)
                Button {
                    guard !isSelected else { return }
                    DevHaptics.light()
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                        selectedModCategory = category
                    }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: category.iconName)
                            .font(.system(size: 11, weight: .semibold))
                        Text(category.title)
                            .font(.system(size: 12, weight: isSelected ? .bold : .semibold, design: .rounded))
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                    }
                    .compatForegroundStyle(isSelected ? Color.white : Color.white.opacity(0.45))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 9)
                    .compatBackground {
                        if isSelected {
                            RoundedRectangle(cornerRadius: 9.5, style: .continuous)
                                .fill(DevUIStyle.cardElevated)
                                .compatOverlay {
                                    SpecularRimBorder(cornerRadius: 9.5, topOpacity: 0.22, midOpacity: 0.06, bottomOpacity: 0.02)
                                }
                                .matchedGeometryEffect(id: "MOD_CATEGORY_PILL", in: modCategoryNamespace)
                        }
                    }
                    .contentShape(RoundedRectangle(cornerRadius: 9.5, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(3)
        .compatBackground(
            DevUIStyle.recessedSlot,
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
        )
        .compatOverlay {
            SpecularRimBorder(cornerRadius: 12, topOpacity: 0.10, midOpacity: 0.04, bottomOpacity: 0.02)
        }
    }

    private func emptyModCategoryCard(for category: ProxyModCategory) -> some View {
        HStack(spacing: 12) {
            AppRowIcon(systemName: category.iconName, tint: AppTheme.subduedText, frameSize: 24)
            VStack(alignment: .leading, spacing: 3) {
                Text("Chưa có file \(category.title)")
                    .font(.body.weight(.semibold))
                    .compatForegroundStyle(Color.white)
                Text("Bạn có thể thêm file .3105 cho mục \(category.title) hoặc dùng nút Nhập .3105.")
                    .font(.caption)
                    .compatForegroundStyle(Color.secondary)
                    .lineLimit(2)
            }
            Spacer()
            Button {
                DevHaptics.light()
                showImporter = true
            } label: {
                Text("Nhập")
                    .font(.system(size: 12, weight: .bold))
                    .compatForegroundStyle(Color.black)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .compatBackground(Color.white, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
            .buttonStyle(TactileButtonStyle(cornerRadius: 10, showRimHighlight: false))
        }
        .padding(.vertical, 4)
    }

    private func tacticalModuleCard(_ mod: ProxyModPreset, index: Int, revision: Int) -> some View {
        let _ = revision >= 0
        let isApplied = DevicePatchService.latestReceipt(projectID: mod.id) != nil
        let runtimeStatus = keyAuth.presetStatus(for: mod.fileName)
        let isMaintenance = runtimeStatus?.isMaintenance ?? false
        let tintColor: Color = isMaintenance ? Color.orange : (isApplied ? AppTheme.success : AppTheme.accent)
        let codeLabel = String(format: "%02d", index + 1)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 6) {
                AppRowIcon(
                    systemName: mod.iconName,
                    tint: tintColor,
                    symbolSize: 18,
                    frameSize: 22
                )
                Text(codeLabel)
                    .font(.system(size: 9, weight: .bold, design: .monospaced))
                    .compatForegroundStyle(Color.white.opacity(0.28))

                Spacer(minLength: 4)

                if isMaintenance {
                    Text("BẢO TRÌ")
                        .font(.system(size: 8.5, weight: .bold, design: .rounded))
                        .compatForegroundStyle(Color.orange)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2.5)
                        .compatBackground(Color.orange.opacity(0.14), in: Capsule())
                } else {
                    PulseLED(color: AppTheme.success, size: 6, isAnimated: false)
                }
            }

            Spacer(minLength: 2)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 4) {
                    Text(mod.name)
                        .font(.system(size: 14, weight: .bold, design: .rounded))
                        .compatForegroundStyle(isMaintenance ? Color.white.opacity(0.65) : Color.white)
                        .lineLimit(1)
                        .minimumScaleFactor(0.80)
                    if isApplied && !isMaintenance {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 11, weight: .bold))
                            .compatForegroundStyle(AppTheme.success)
                    }
                }

                Text(
                    isMaintenance && !(runtimeStatus?.message.isEmpty ?? true)
                        ? (runtimeStatus?.message ?? mod.subtitle)
                        : mod.subtitle
                )
                .font(.system(size: 11, weight: .medium))
                .compatForegroundStyle(isMaintenance ? Color.orange.opacity(0.82) : AppTheme.subduedText)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, minHeight: 108, alignment: .topLeading)
        .compatBackground(DevUIStyle.cardBase, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
        .compatOverlay {
            if isMaintenance {
                SpecularRimBorder(
                    cornerRadius: 20,
                    color: Color.orange,
                    topOpacity: 0.35,
                    midOpacity: 0.10,
                    bottomOpacity: 0.02
                )
            } else {
                SpecularRimBorder(cornerRadius: 20)
            }
        }
        .opacity(isMaintenance ? 0.78 : 1.0)
        .contentShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
    }

    private var wallpaperSymbol: String {
        if #available(iOS 18.0, *) {
            return "photo.on.rectangle.angled.fill"
        }
        return "photo.fill.on.rectangle.fill"
    }

    private func reloadWallpaperPackages() {
        wallpaperPackages = WallpaperPackageStore.packages()
    }

    private func deleteWallpaperPackage(_ package: WallpaperStagedPackage) {
        do {
            try WallpaperPackageStore.delete(package)
            reloadWallpaperPackages()
        } catch {
            wallpaperImportFeedback = WallpaperImportFeedback(
                titleKey: "wallpaper.operation_failed",
                message: wallpaperErrorMessage(error)
            )
        }
    }

    private func importWallpaperPackages(_ urls: [URL]) {
        guard !isImportingWallpapers else { return }
        isImportingWallpapers = true
        DispatchQueue.global(qos: .userInitiated).async {
            var imported = 0
            var failures: [String] = []
            for url in urls {
                do {
                    _ = try WallpaperPackageStore.importPackage(from: url)
                    imported += 1
                    log("wallpaper: staged \(url.lastPathComponent)")
                } catch {
                    failures.append(
                        "\(url.lastPathComponent): \(wallpaperErrorMessage(error))"
                    )
                    log("wallpaper: import rejected \(url.lastPathComponent)")
                }
            }
            DispatchQueue.main.async {
                isImportingWallpapers = false
                reloadWallpaperPackages()
                wallpaperImportFeedback = WallpaperImportFeedback(
                    titleKey: failures.isEmpty
                        ? "wallpaper.import_done_title"
                        : "wallpaper.import_result_title",
                    message: failures.isEmpty
                        ? language.text(
                            "wallpaper.import_done_message",
                            Int64(imported)
                        )
                        : failures.joined(separator: "\n")
                )
            }
        }
    }

    private func wallpaperErrorMessage(_ error: Error) -> String {
        if let wallpaperError = error as? WallpaperLabError {
            return language.text(wallpaperError.localizationKey)
        }
        return language.text("wallpaper.error.unknown")
    }

    @ViewBuilder
    private func itemRow(_ item: PatchLibraryItem) -> some View {
        if item.isLocked {
            Button { store.requestUnlock(for: item) } label: {
                HStack(spacing: 8) {
                    PatchProjectRow(item: item, language: language)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 11, weight: .semibold))
                        .compatForegroundStyle(AppTheme.subduedText.opacity(0.75))
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(AppPressableStyle())
        } else {
            NavigationLink(destination:
                PatchProjectDetailView(store: store, projectID: item.id)
            ) {
                HStack(spacing: 8) {
                    PatchProjectRow(item: item, language: language)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 11, weight: .semibold))
                        .compatForegroundStyle(AppTheme.subduedText.opacity(0.75))
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(AppPressableStyle())
        }
    }

    private var emptyState: some View {
        HStack(spacing: 12) {
            AppRowIcon(systemName: "shippingbox", tint: AppTheme.accentSoft, symbolSize: 20, frameSize: 26)
            VStack(alignment: .leading, spacing: 3) {
                Text("Chưa có dự án")
                    .font(.system(size: 13.5, weight: .bold, design: .rounded))
                    .compatForegroundStyle(Color.white)
                    .lineLimit(1)
                Text(".3105 • .tendies")
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .compatForegroundStyle(AppTheme.subduedText)
                    .lineLimit(1)
            }
            Spacer(minLength: 6)
            Menu {
                Button {
                    showCreate = true
                } label: {
                    Label(language.text("patch.new"), systemImage: "doc.badge.plus")
                }
                Button {
                    showImporter = true
                } label: {
                    Label(language.text("patch.import"), systemImage: "square.and.arrow.down")
                }
                Button {
                    showWallpaperImporter = true
                } label: {
                    Label(language.text("wallpaper.import"), systemImage: CompatSymbol.resolve("photo.badge.plus"))
                }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "plus")
                        .font(.system(size: 11, weight: .bold))
                    Text("Nhập")
                        .font(.system(size: 12, weight: .bold, design: .rounded))
                }
                .compatForegroundStyle(Color.black)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .compatBackground(Color.white, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
            .buttonStyle(TactileButtonStyle(cornerRadius: 10, showRimHighlight: false))
        }
        .padding(.horizontal, 14)
        .frame(maxWidth: .infinity, minHeight: 76, maxHeight: 76, alignment: .leading)
        .compatBackground(DevUIStyle.recessedSlot, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .compatOverlay {
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(Color.white.opacity(0.16), style: StrokeStyle(lineWidth: 1, dash: [4, 4]))
        }
    }

    private var loadingState: some View {
        HStack(spacing: 12) {
            ProgressView()
                .compatProgressTint(AppTheme.accent)
            Text(language.text("installed.loading"))
                .font(.system(size: 12.5, weight: .medium))
                .compatForegroundStyle(AppTheme.subduedText)
            Spacer()
        }
        .padding(.horizontal, 14)
        .frame(maxWidth: .infinity, minHeight: 76, alignment: .leading)
        .compatBackground(DevUIStyle.recessedSlot, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .compatOverlay {
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(Color.white.opacity(0.14), style: StrokeStyle(lineWidth: 1, dash: [4, 4]))
        }
    }


}

private struct WallpaperImportFeedback: Identifiable {
    let id = UUID()
    let titleKey: String
    let message: String
}

private struct PatchProjectRow: View {
    let item: PatchLibraryItem
    let language: AppLanguage

    var body: some View {
        HStack(spacing: 12) {
            AppRowIcon(systemName: item.isLocked ? "lock.doc.fill" : "shippingbox.fill", symbolSize: 17, frameSize: 24)
            VStack(alignment: .leading, spacing: 3) {
                Text(item.project?.name ?? language.text("patch.locked_project"))
                    .font(.body.weight(.semibold))
                    .compatForegroundStyle(Color.primary)
                    .lineLimit(1)
                InstalledContentKindBadge(kind: .patch, language: language)
                if let author = item.project?.author, !author.isEmpty {
                    Text(language.text("patch.by_author", author))
                        .font(.caption)
                        .compatForegroundStyle(Color.secondary)
                }
                Text(rowDetail)
                    .font(.caption)
                    .compatForegroundStyle(Color.secondary)
            }
            Spacer()
            if item.summary.isPasswordProtected {
                Image(systemName: "key.fill")
                    .font(.caption)
                    .compatForegroundStyle(Color.secondary)
                    .accessibilityLabel(language.text("patch.password_protected"))
            }
            if item.project?.isPrivate == true {
                Image(systemName: "eye.slash.fill")
                    .font(.caption)
                    .compatForegroundStyle(AppTheme.accent)
                    .accessibilityLabel(language.text("patch.private"))
            }
        }
        .padding(.vertical, 4)
    }

    private var rowDetail: String {
        if item.isLocked {
            return language.text("patch.tap_to_unlock")
        }
        if item.project?.isPrivate == true, !item.isAuthorCopy {
            return language.text("patch.private_received")
        }
        return language.text(
            item.summary.schemaVersion >= 2
                ? "patch.workspace_items_count"
                : "patch.rules_count",
            Int64((item.project?.rules.count ?? 0) + (item.project?.directories.count ?? 0))
        )
    }
}

private enum InstalledContentKind {
    case patch
    case wallpaper

    var localizationKey: String {
        switch self {
        case .patch: return "installed.kind.patch"
        case .wallpaper: return "installed.kind.wallpaper"
        }
    }

    var systemImage: String {
        switch self {
        case .patch: return "shippingbox.fill"
        case .wallpaper: return "photo.fill"
        }
    }
}

private struct InstalledContentKindBadge: View {
    let kind: InstalledContentKind
    let language: AppLanguage

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: kind.systemImage)
                .accessibilityHidden(true)
            Text(language.text(kind.localizationKey))
        }
            .font(.caption2.weight(.semibold))
            .compatForegroundStyle(AppTheme.accent)
            .padding(.horizontal, 8)
            .frame(height: 24)
            .compatBackground(AppTheme.accent.opacity(0.12), in: Capsule())
            .fixedSize()
            .accessibilityElement(children: .combine)
    }
}

struct PatchUnlockView: View {
    @Environment(\.appLanguage) private var language
    @Environment(\.presentationMode) private var presentationMode
    @ObservedObject var store: PatchProjectStore
    let request: PatchPasswordRequest
    @State private var password = ""

    var body: some View {
        CompatNavigationStack {
            Form {
                Section(
                    footer: Group {
                        if let origin = request.origin {
                            Text(language.text(
                                "patch.password_repo_contact",
                                origin.repositoryName
                            ))
                        } else {
                            Text(language.text("patch.password_once_message"))
                        }
                    }
                ) {
                    SecureField(language.text("patch.password"), text: $password, onCommit: unlock)
                        .textContentType(.password)
                        .compatSubmitLabel(.done)
                        .onChange(of: password) { _ in
                            store.clearUnlockError()
                        }
                    if let errorKey = store.unlockErrorKey {
                        Text(language.text(errorKey))
                            .font(.footnote)
                            .compatForegroundStyle(Color.red)
                    }
                }
            }
            .navigationTitle(language.text("patch.unlock"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(language.text("common.cancel")) { presentationMode.wrappedValue.dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(language.text("patch.unlock"), action: unlock)
                        .disabled(password.isEmpty || store.isBusy)
                }
            }
        }
    }

    private func unlock() {
        guard !password.isEmpty else { return }
        store.unlock(password: password)
    }
}

private struct PatchStorePresentationModifier: ViewModifier {
    @Environment(\.appLanguage) private var language
    @ObservedObject var store: PatchProjectStore

    func body(content: Content) -> some View {
        content
            .sheet(item: $store.passwordRequest, onDismiss: store.cancelUnlock) { request in
                PatchUnlockView(store: store, request: request)
            }
            .alert(item: $store.alert) { alert in
                Alert(
                    title: Text(language.text(alert.titleKey)),
                    message: Text(alert.message(language: language)),
                    dismissButton: .default(Text(language.text("common.ok")))
                )
            }
    }
}

extension View {
    func patchStorePresentation(_ store: PatchProjectStore) -> some View {
        modifier(PatchStorePresentationModifier(store: store))
    }
}

private struct PatchProjectDetailView: View {
    @Environment(\.appLanguage) private var language
    @ObservedObject var store: PatchProjectStore
    let projectID: UUID
    @State private var showEditor = false
    @State private var editingRule: PatchRule?
    @State private var showApplyConfirmation = false
    @State private var showRestoreConfirmation = false
    @State private var showChangedRestoreConfirmation = false
    @State private var showResetConfirmation = false
    @State private var restoreChangedPaths: [String] = []
    @State private var isWorking = false
    @State private var actionAlert: PatchStoreAlert?
    @State private var shareRequest: PatchShareRequest?

    private var item: PatchLibraryItem? {
        store.items.first(where: { $0.id == projectID })
    }

    private var receipt: PatchTransactionReceipt? {
        DevicePatchService.latestReceipt(projectID: projectID)
    }

    private var isWorkspaceProject: Bool {
        (item?.summary.schemaVersion ?? 1) >= 2
    }

    var body: some View {
        List {
            if let item, let project = item.project {
                Section(header: Text(language.text("patch.information"))) {
                    if !project.author.isEmpty {
                        patchInfoRow(
                            label: language.text("patch.author"),
                            value: project.author
                        )
                    }
                    patchInfoRow(label: language.text("patch.privacy")) {
                        Label(
                            language.text(project.isPrivate
                                ? "patch.private"
                                : "patch.public"),
                            systemImage: project.isPrivate
                                ? "eye.slash.fill"
                                : "eye"
                        )
                        .compatForegroundStyle(project.isPrivate ? AppTheme.accent : Color.secondary)
                    }
                    if let origin = item.origin {
                        patchInfoRow(
                            label: language.text("repository.source"),
                            value: origin.repositoryName
                        )
                    }
                }

                if project.isPrivate && !item.canInspectContents {
                    Section {
                        VStack(spacing: 10) {
                            Image(systemName: "lock.shield.fill")
                                .font(.system(size: 30, weight: .medium))
                                .compatForegroundStyle(AppTheme.accent)
                            Text(language.text("patch.private_hidden_title"))
                                .font(.headline)
                            Text(language.text("patch.private_hidden_message"))
                                .font(.subheadline)
                                .compatForegroundStyle(Color.secondary)
                                .multilineTextAlignment(.center)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 20)
                    }
                } else if isWorkspaceProject {
                    Section(
                        header: Text(language.text("patch.workspace")),
                        footer: Text(language.text("patch.workspace_detail_footer"))
                    ) {
                        ForEach(project.allBundleIdentifiers, id: \.self) { bundleID in
                            Label {
                                Text(bundleID)
                                    .font(.system(.subheadline, design: .monospaced))
                            } icon: {
                                Image(systemName: CompatSymbol.resolve("app.dashed"))
                                    .compatForegroundStyle(AppTheme.accent)
                            }
                        }
                        CompatLabeledContent(language.text("patch.files")) {
                            Text("\(project.rules.count)")
                        }
                        CompatLabeledContent(language.text("patch.folders")) {
                            Text("\(project.directories.count)")
                        }
                        if let workspaceURL = item.workspaceURL {
                            NavigationLink(destination:
                                FileBrowserView(
                                    containerPath: workspaceURL.path,
                                    title: project.name,
                                    bundleID: nil
                                )
                            ) {
                                Label(
                                    language.text("patch.open_workspace"),
                                    systemImage: "folder"
                                )
                            }
                        }
                    }
                } else {
                    Section(
                        header: Text(language.text("patch.rules")),
                        footer: Text(language.text("patch.legacy_footer"))
                    ) {
                        ForEach(project.rules) { rule in
                            Button {
                                editingRule = rule
                            } label: {
                                HStack(spacing: 10) {
                                    ruleSummary(rule)
                                    Spacer(minLength: 8)
                                    Image(systemName: "chevron.right")
                                        .font(.caption.weight(.semibold))
                                        .compatTertiaryForegroundStyle()
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityHint(language.text("patch.edit_rule_hint"))
                        }
                    }
                }

                Section(header: Text(language.text("patch.password"))) {
                    HStack(spacing: 12) {
                        Image(systemName: item.summary.isPasswordProtected ? "lock.fill" : "lock.open")
                            .compatForegroundStyle(AppTheme.accent)
                            .frame(width: 24)
                        Text(language.text(item.summary.isPasswordProtected
                            ? "patch.password_locked"
                            : "patch.no_password"))
                            .font(.subheadline)
                    }
                }

                Section(footer: Text(language.text("patch.apply_footer"))) {
                    PatchApplyToggleRow(
                        isApplied: receipt != nil,
                        isWorking: isWorking,
                        isMaintenance: false,
                        offTitle: "Bật / Tắt bản chỉnh sửa",
                        onTitle: "Đang bật (Đã áp dụng)",
                        offSubtitle: "Gạt bật để áp dụng bản chỉnh sửa",
                        onSubtitle: "Gạt tắt để khôi phục tệp gốc",
                        workingApplySubtitle: "Đang áp dụng...",
                        workingRestoreSubtitle: "Đang khôi phục tệp gốc...",
                        onToggle: { enable in
                            if enable {
                                guard receipt == nil else { return }
                                apply()
                            } else {
                                guard receipt != nil else { return }
                                prepareRestore()
                            }
                        }
                    )

                    Button {
                        showApplyConfirmation = true
                    } label: {
                        actionLabel("patch.apply", systemImage: "checkmark.shield.fill")
                    }
                    .disabled(isWorking || receipt != nil)

                    if receipt != nil {
                        Button {
                            showResetConfirmation = true
                        } label: {
                            actionLabel("patch.reset", systemImage: "arrow.counterclockwise.circle")
                        }
                        .disabled(isWorking)

                        CompatRoleButton(role: .destructive) {
                            showRestoreConfirmation = true
                        } label: {
                            actionLabel("patch.restore", systemImage: "arrow.uturn.backward.circle")
                        }
                        .disabled(isWorking)
                    }

                    Button(action: prepareExport) {
                        actionLabel("patch.export", systemImage: "square.and.arrow.up")
                    }
                    .disabled(isWorking)
                }

                Section {
                    Color.clear
                        .frame(height: 85)
                        .listRowBackground(Color.clear)
                        .compatListRowSeparatorHidden()
                }
            }
        }
        .listStyle(.insetGrouped)
        .compatSafeAreaInset(edge: .bottom) {
            Color.clear.frame(height: 30)
        }
        .navigationTitle(item?.project?.name ?? language.text("patch.title"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                if isWorking {
                    ProgressView()
                } else if !isWorkspaceProject, item?.canInspectContents == true {
                    Button(language.text("patch.edit")) { showEditor = true }
                        .disabled(item?.project == nil)
                }
            }
        }
        .sheet(isPresented: $showEditor) {
            if let item, let project = item.project {
                PatchProjectEditorView(
                    existingProject: project,
                    passwordIsProtected: item.summary.isPasswordProtected
                ) { updatedProject, _ in
                    store.update(project: updatedProject)
                }
            }
        }
        .sheet(item: $editingRule) { rule in
            PatchRuleEditorView(rule: rule) { updatedRule in
                updateRule(updatedRule)
            }
        }
        .compatConfirmationDialog(
            language.text("patch.apply_confirm_title"),
            isPresented: $showApplyConfirmation,
            titleVisibility: .visible,
            message: language.text("patch.apply_confirm_message"),
            actions: [
                CompatActionItem(language.text("patch.apply")) { apply() },
                CompatActionItem(language.text("common.cancel"), role: .cancel)
            ]
        )
        .compatConfirmationDialog(
            language.text("patch.restore_confirm_title"),
            isPresented: $showRestoreConfirmation,
            titleVisibility: .visible,
            message: language.text("patch.restore_confirm_message"),
            actions: [
                CompatActionItem(language.text("patch.restore"), role: .destructive) { prepareRestore() },
                CompatActionItem(language.text("common.cancel"), role: .cancel)
            ]
        )
        .compatConfirmationDialog(
            language.text("patch.restore_changed_title"),
            isPresented: $showChangedRestoreConfirmation,
            titleVisibility: .visible,
            message: changedRestoreMessage,
            actions: [
                CompatActionItem(language.text("patch.restore_changed_action"), role: .destructive) {
                    restore(allowChangedTargets: true)
                },
                CompatActionItem(language.text("common.cancel"), role: .cancel)
            ]
        )
        .compatConfirmationDialog(
            language.text("patch.reset_confirm_title"),
            isPresented: $showResetConfirmation,
            titleVisibility: .visible,
            message: language.text("patch.reset_confirm_message"),
            actions: [
                CompatActionItem(language.text("patch.reset"), role: .destructive) { resetToAppliedState() },
                CompatActionItem(language.text("common.cancel"), role: .cancel)
            ]
        )
        .alert(item: $actionAlert) { alert in
            Alert(
                title: Text(language.text(alert.titleKey)),
                message: Text(alert.message(language: language)),
                dismissButton: .default(Text(language.text("common.ok")))
            )
        }
        .sheet(item: $shareRequest) { request in
            PatchActivityView(items: [request.url])
                .ignoresSafeArea()
        }
    }

    private func actionLabel(_ key: String, systemImage: String) -> some View {
        Label(language.text(key), systemImage: systemImage)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func patchInfoRow(
        label: String,
        value: String
    ) -> some View {
        patchInfoRow(label: label) {
            Text(value)
                .compatForegroundStyle(Color.primary)
        }
    }

    private func patchInfoRow<Content: View>(
        label: String,
        @ViewBuilder value: () -> Content
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .compatForegroundStyle(Color.secondary)
            Spacer(minLength: 16)
            value()
                .multilineTextAlignment(.trailing)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.subheadline)
        .padding(.vertical, 5)
    }

    private func ruleSummary(_ rule: PatchRule) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(rule.bundleID)
                .font(.subheadline.weight(.semibold))
                .compatForegroundStyle(Color.primary)
            Text(rule.relativePath)
                .font(.system(.caption, design: .monospaced))
                .compatForegroundStyle(Color.secondary)
                .lineLimit(2)
            Label(rule.replacementFilename, systemImage: "arrow.triangle.2.circlepath")
                .font(.caption)
                .compatForegroundStyle(AppTheme.accent)
        }
        .padding(.vertical, 3)
    }

    private func updateRule(_ updatedRule: PatchRule) {
        guard var project = item?.project,
              let index = project.rules.firstIndex(where: { $0.id == updatedRule.id }) else {
            return
        }
        project.rules[index] = updatedRule
        project.updatedAt = Date()
        do {
            try PatchPackageCodec.validate(project)
            store.update(project: project)
        } catch let error as PatchPackageError {
            actionAlert = PatchStoreAlert(
                titleKey: "common.failed",
                messageKey: error.localizationKey,
                messageArgument: error.localizationArgument
            )
        } catch {
            actionAlert = PatchStoreAlert(
                titleKey: "common.failed",
                messageKey: "patch.error.invalid_project"
            )
        }
    }

    private func apply() {
        guard let item, let baseProject = item.project else { return }
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                let project = item.summary.schemaVersion >= 2 && item.canInspectContents
                    ? try PatchProjectLibrary.synchronizeWorkspace(item: item)
                    : baseProject
                _ = try DevicePatchService.apply(project: project)
                await MainActor.run {
                    store.reload()
                    isWorking = false
                    actionAlert = PatchStoreAlert(titleKey: "common.done", messageKey: "patch.applied_message")
                }
            } catch let error as PatchPackageError {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: privateErrorKey(for: error),
                        messageArgument: privateErrorArgument(for: error)
                    )
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(titleKey: "common.failed", messageKey: "patch.error.apply")
                }
            }
        }
    }

    private func prepareExport() {
        guard let item else { return }
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                if item.summary.schemaVersion >= 2, item.canInspectContents {
                    _ = try PatchProjectLibrary.synchronizeWorkspace(item: item)
                }
                await MainActor.run {
                    store.reload()
                    isWorking = false
                    shareRequest = PatchShareRequest(url: item.packageURL)
                }
            } catch let error as PatchPackageError {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: privateErrorKey(for: error),
                        messageArgument: privateErrorArgument(for: error)
                    )
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: "patch.error.invalid_project"
                    )
                }
            }
        }
    }

    private var changedRestoreMessage: String {
        guard item?.project?.isPrivate != true || item?.isAuthorCopy == true else {
            return language.text(
                "patch.restore_changed_private_message",
                Int64(restoreChangedPaths.count)
            )
        }
        var visiblePaths = restoreChangedPaths.prefix(5).joined(separator: "\n")
        if restoreChangedPaths.count > 5 {
            visiblePaths += "\n…"
        }
        return language.text(
            "patch.restore_changed_message",
            Int64(restoreChangedPaths.count),
            visiblePaths
        )
    }

    private func prepareRestore() {
        guard let receipt else { return }
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                let inspection = try DevicePatchService.inspectRestore(receipt: receipt)
                if inspection.changedTargets.isEmpty {
                    try DevicePatchService.restore(receipt: receipt)
                    await MainActor.run {
                        isWorking = false
                        actionAlert = PatchStoreAlert(
                            titleKey: "common.done",
                            messageKey: "patch.restored_message"
                        )
                    }
                } else {
                    await MainActor.run {
                        isWorking = false
                        restoreChangedPaths = inspection.changedTargets.map(\.displayPath)
                        showChangedRestoreConfirmation = true
                    }
                }
            } catch let error as PatchPackageError {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: privateErrorKey(for: error),
                        messageArgument: privateErrorArgument(for: error)
                    )
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: "patch.error.restore"
                    )
                }
            }
        }
    }

    private func restore(allowChangedTargets: Bool) {
        guard let receipt else { return }
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                try DevicePatchService.restore(
                    receipt: receipt,
                    allowChangedTargets: allowChangedTargets
                )
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(titleKey: "common.done", messageKey: "patch.restored_message")
                }
            } catch let error as PatchPackageError {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: privateErrorKey(for: error),
                        messageArgument: privateErrorArgument(for: error)
                    )
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(titleKey: "common.failed", messageKey: "patch.error.restore")
                }
            }
        }
    }

    private func resetToAppliedState() {
        guard let receipt, let project = item?.project else { return }
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                try DevicePatchService.resetToAppliedState(
                    receipt: receipt,
                    project: project
                )
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.done",
                        messageKey: "patch.reset_message"
                    )
                }
            } catch let error as PatchPackageError {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: privateErrorKey(for: error),
                        messageArgument: privateErrorArgument(for: error)
                    )
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: "patch.error.reset"
                    )
                }
            }
        }
    }

    private func privateErrorKey(for error: PatchPackageError) -> String {
        guard item?.project?.isPrivate == true,
              item?.isAuthorCopy == false else {
            return error.localizationKey
        }
        return "patch.error.private_operation"
    }

    private func privateErrorArgument(for error: PatchPackageError) -> String? {
        guard item?.project?.isPrivate == true,
              item?.isAuthorCopy == false else {
            return error.localizationArgument
        }
        return nil
    }
}

private struct PatchShareRequest: Identifiable {
    let id = UUID()
    let url: URL
}

private struct PatchActivityView: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(
        _ uiViewController: UIActivityViewController,
        context: Context
    ) {}
}

// MARK: - Proxy Manager & Configuration

class ProxyManager: ObservableObject {
    static let shared = ProxyManager()

    private let enabledKey = "PHUCVN_PROXY_ENABLED"
    private let hostKey = "PHUCVN_PROXY_HOST"
    private let portKey = "PHUCVN_PROXY_PORT"
    private let typeKey = "PHUCVN_PROXY_TYPE"
    private let userKey = "PHUCVN_PROXY_USERNAME"
    private let passKey = "PHUCVN_PROXY_PASSWORD"
    private let bypassAntiCheatKey = "PHUCVN_PROXY_BYPASS_AC"
    private let optimizePingKey = "PHUCVN_PROXY_OPTIMIZE_PING"

    @Published var isEnabled: Bool {
        didSet { UserDefaults.standard.set(isEnabled, forKey: enabledKey) }
    }
    @Published var host: String {
        didSet { UserDefaults.standard.set(host, forKey: hostKey) }
    }
    @Published var port: String {
        didSet { UserDefaults.standard.set(port, forKey: portKey) }
    }
    @Published var proxyType: String {
        didSet { UserDefaults.standard.set(proxyType, forKey: typeKey) }
    }
    @Published var username: String {
        didSet { UserDefaults.standard.set(username, forKey: userKey) }
    }
    @Published var password: String {
        didSet { UserDefaults.standard.set(password, forKey: passKey) }
    }
    @Published var bypassAntiCheat: Bool {
        didSet { UserDefaults.standard.set(bypassAntiCheat, forKey: bypassAntiCheatKey) }
    }
    @Published var optimizePing: Bool {
        didSet { UserDefaults.standard.set(optimizePing, forKey: optimizePingKey) }
    }

    init() {
        self.isEnabled = UserDefaults.standard.bool(forKey: "PHUCVN_PROXY_ENABLED")
        self.host = UserDefaults.standard.string(forKey: "PHUCVN_PROXY_HOST") ?? ""
        self.port = UserDefaults.standard.string(forKey: "PHUCVN_PROXY_PORT") ?? "8080"
        self.proxyType = UserDefaults.standard.string(forKey: "PHUCVN_PROXY_TYPE") ?? "HTTP"
        self.username = UserDefaults.standard.string(forKey: "PHUCVN_PROXY_USERNAME") ?? ""
        self.password = UserDefaults.standard.string(forKey: "PHUCVN_PROXY_PASSWORD") ?? ""
        self.bypassAntiCheat = UserDefaults.standard.object(forKey: "PHUCVN_PROXY_BYPASS_AC") as? Bool ?? true
        self.optimizePing = UserDefaults.standard.object(forKey: "PHUCVN_PROXY_OPTIMIZE_PING") as? Bool ?? true
    }

    func testConnection(completion: @escaping (Bool, String) -> Void) {
        guard !host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            completion(false, "Vui lòng nhập địa chỉ máy chủ (Host / IP)!")
            return
        }

        guard let portNum = Int(port), portNum > 0, portNum <= 65535 else {
            completion(false, "Cổng kết nối (Port) không hợp lệ (1-65535)!")
            return
        }

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 5
        config.connectionProxyDictionary = [
            "HTTPEnable": 1,
            "HTTPProxy": host,
            "HTTPPort": portNum,
            "HTTPSEnable": 1,
            "HTTPSProxy": host,
            "HTTPSPort": portNum
        ]

        let startTime = CFAbsoluteTimeGetCurrent()
        let session = URLSession(configuration: config)
        guard let testUrl = URL(string: "https://www.google.com") else {
            completion(false, "URL không hợp lệ")
            return
        }
        var req = URLRequest(url: testUrl)
        req.httpMethod = "HEAD"
        req.timeoutInterval = 5

        session.dataTask(with: req) { _, response, error in
            let duration = Int((CFAbsoluteTimeGetCurrent() - startTime) * 1000)
            DispatchQueue.main.async {
                if let error = error {
                    completion(false, "Lỗi kết nối: \(error.localizedDescription)")
                } else {
                    completion(true, "Kết nối Proxy thành công! (Độ trễ: \(duration)ms)")
                }
            }
        }.resume()
    }
}

// MARK: - Proxy Manager Sheet View

struct ProxyManagerView: View {
    @ObservedObject var proxy = ProxyManager.shared
    @Environment(\.presentationMode) private var presentationMode

    @State private var hostInput: String = ""
    @State private var portInput: String = ""
    @State private var typeSelection: String = "HTTP"
    @State private var userInput: String = ""
    @State private var passInput: String = ""
    @State private var testResult: String? = nil
    @State private var isSuccess = false
    @State private var isTesting = false

    private let proxyTypes = ["HTTP", "HTTPS", "SOCKS5"]

    // Danh sách gợi ý Proxy tối ưu cho FFVN & Game
    private let suggestedProxies = [
        ("Proxy Việt Nam VIP (FFVN Low Ping)", "103.179.188.12", "8080", "HTTP"),
        ("Proxy Singapore (Tối ưu định tuyến)", "139.180.215.89", "3128", "HTTP"),
        ("Proxy Bypass Anti-Cheat Game", "103.161.119.34", "8080", "HTTP")
    ]

    var body: some View {
        CompatNavigationStack {
            ZStack {
                AppPageBackground()

                ScrollView {
                    VStack(alignment: .leading, spacing: 20) {
                        // Card Trạng thái
                        statusCard

                        // Card Cấu hình máy chủ
                        configCard

                        // Card Tính năng chơi game
                        gamingCard

                        // Card Danh sách Proxy mẫu
                        suggestedCard

                        Spacer(minLength: 30)
                    }
                    .padding(AppTheme.pageInset)
                }
            }
            .navigationTitle("Cấu Hình Proxy")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Xong") {
                        saveSettings()
                        presentationMode.wrappedValue.dismiss()
                    }
                    .font(.system(size: 13, weight: .bold))
                    .compatForegroundStyle(AppTheme.accent)
                }
            }
            .onAppear {
                loadSettings()
            }
        }
    }

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                HStack(spacing: 8) {
                    Circle()
                        .fill(proxy.isEnabled ? AppTheme.success : Color.gray)
                        .frame(width: 10, height: 10)
                    Text(proxy.isEnabled ? "PROXY ĐANG HOẠT ĐỘNG" : "PROXY ĐANG TẮT")
                        .font(.system(size: 12, weight: .bold, design: .rounded))
                        .compatForegroundStyle(proxy.isEnabled ? AppTheme.success : AppTheme.subduedText)
                }
                Spacer()
                Toggle("", isOn: $proxy.isEnabled)
                    .labelsHidden()
                    .compatTint(AppTheme.success)
            }

            if proxy.isEnabled && !proxy.host.isEmpty {
                HStack {
                    Image(systemName: CompatSymbol.resolve("globe.asia.australia.fill"))
                        .font(.system(size: 13))
                        .compatForegroundStyle(AppTheme.accentSoft)
                    Text("\(proxy.proxyType)://\(proxy.host):\(proxy.port)")
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .compatForegroundStyle(Color.white)
                }
                .padding(.top, 2)
            }
        }
        .padding(16)
        .compatBackground(AppTheme.consoleBackground, in: RoundedRectangle(cornerRadius: 18))
        .compatOverlay { AppCardBorder(cornerRadius: 18) }
    }

    private var configCard: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("THÔNG TIN MÁY CHỦ PROXY")
                .font(.system(size: 10, weight: .bold, design: .rounded))
                .tracking(1.2)
                .compatForegroundStyle(AppTheme.accentSoft)

            // Chọn loại
            VStack(alignment: .leading, spacing: 6) {
                Text("Giao thức Proxy")
                    .font(.system(size: 12, weight: .semibold))
                    .compatForegroundStyle(Color.white)

                Picker("Loại Proxy", selection: $typeSelection) {
                    ForEach(proxyTypes, id: \.self) { t in
                        Text(t).tag(t)
                    }
                }
                .pickerStyle(.segmented)
            }

            // Host & Port
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Máy chủ (Host / IP)")
                        .font(.system(size: 12, weight: .semibold))
                        .compatForegroundStyle(Color.white)
                    TextField("VD: 103.179.188.12", text: $hostInput)
                        .compatAutocorrectionDisabled()
                        .compatTextInputAutocapitalization(.never)
                        .font(.system(size: 13, design: .monospaced))
                        .compatForegroundStyle(Color.white)
                        .padding(12)
                        .background(AppTheme.pageBackground)
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                        .compatOverlay { RoundedRectangle(cornerRadius: 12).strokeBorder(Color.white.opacity(0.18), lineWidth: 1) }
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("Cổng (Port)")
                        .font(.system(size: 12, weight: .semibold))
                        .compatForegroundStyle(Color.white)
                    TextField("8080", text: $portInput)
                        .keyboardType(.numberPad)
                        .font(.system(size: 13, design: .monospaced))
                        .compatForegroundStyle(Color.white)
                        .padding(12)
                        .frame(width: 90)
                        .background(AppTheme.pageBackground)
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                        .compatOverlay { RoundedRectangle(cornerRadius: 12).strokeBorder(Color.white.opacity(0.18), lineWidth: 1) }
                }
            }

            // Username & Password
            VStack(alignment: .leading, spacing: 6) {
                Text("Tài khoản xác thực (Nếu có)")
                    .font(.system(size: 12, weight: .semibold))
                    .compatForegroundStyle(Color.white)
                TextField("Tên đăng nhập (Username)", text: $userInput)
                    .compatAutocorrectionDisabled()
                    .compatTextInputAutocapitalization(.never)
                    .font(.system(size: 13))
                    .compatForegroundStyle(Color.white)
                    .padding(12)
                    .background(AppTheme.pageBackground)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                    .compatOverlay { RoundedRectangle(cornerRadius: 12).strokeBorder(Color.white.opacity(0.18), lineWidth: 1) }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Mật khẩu (Nếu có)")
                    .font(.system(size: 12, weight: .semibold))
                    .compatForegroundStyle(Color.white)
                SecureField("Mật khẩu Proxy", text: $passInput)
                    .font(.system(size: 13))
                    .compatForegroundStyle(Color.white)
                    .padding(12)
                    .background(AppTheme.pageBackground)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                    .compatOverlay { RoundedRectangle(cornerRadius: 12).strokeBorder(Color.white.opacity(0.18), lineWidth: 1) }
            }

            // Kết quả kiểm tra
            if let result = testResult {
                HStack(spacing: 8) {
                    Image(systemName: isSuccess ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                        .compatForegroundStyle(isSuccess ? AppTheme.success : AppTheme.danger)
                    Text(result)
                        .font(.system(size: 12, weight: .medium))
                        .compatForegroundStyle(isSuccess ? AppTheme.success : AppTheme.danger)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .compatBackground((isSuccess ? AppTheme.success : AppTheme.danger).opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
            }

            // Nút Kiểm tra Ping
            Button {
                saveSettings()
                runPingTest()
            } label: {
                HStack(spacing: 8) {
                    if isTesting {
                        ProgressView().compatProgressTint(Color.white).compatControlSize(.small)
                        Text("ĐANG ĐO ĐỘ TRỄ PING...")
                    } else {
                        Image(systemName: "antenna.radiowaves.left.and.right")
                        Text("KIỂM TRA KẾT NỐI (PING)")
                    }
                }
                .font(.system(size: 12, weight: .bold, design: .rounded))
                .compatForegroundStyle(Color.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .compatBackground(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
                .compatOverlay { RoundedRectangle(cornerRadius: 12).strokeBorder(Color.white.opacity(0.15), lineWidth: 1) }
            }
            .disabled(isTesting)

            // Nút Lưu cấu hình
            Button {
                saveSettings()
                proxy.isEnabled = true
                presentationMode.wrappedValue.dismiss()
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.shield.fill")
                    Text("LƯU & KÍCH HOẠT PROXY")
                }
                .font(.system(size: 13, weight: .bold, design: .rounded))
                .compatForegroundStyle(Color.black)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 13)
                .compatBackground(AppTheme.accent, in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .padding(18)
        .compatBackground(AppTheme.consoleBackground, in: RoundedRectangle(cornerRadius: 20))
        .compatOverlay { AppCardBorder(cornerRadius: 20) }
    }

    private var gamingCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("TÍNH NĂNG NÂNG CAO CHO GAME")
                .font(.system(size: 10, weight: .bold, design: .rounded))
                .tracking(1.2)
                .compatForegroundStyle(AppTheme.accentSoft)

            Toggle(isOn: $proxy.bypassAntiCheat) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Chặn log Anti-Cheat")
                        .font(.system(size: 13, weight: .semibold))
                        .compatForegroundStyle(Color.white)
                    Text("Tự động chặn gửi dữ liệu kiểm tra từ game lên máy chủ")
                        .font(.system(size: 10.5))
                        .compatForegroundStyle(AppTheme.subduedText)
                }
            }
            .compatTint(AppTheme.success)

            Divider().background(Color.white.opacity(0.08))

            Toggle(isOn: $proxy.optimizePing) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Tối ưu hóa đường truyền (Giảm Ping)")
                        .font(.system(size: 13, weight: .semibold))
                        .compatForegroundStyle(Color.white)
                    Text("Ưu tiên các gói tin game để giảm giật lag")
                        .font(.system(size: 10.5))
                        .compatForegroundStyle(AppTheme.subduedText)
                }
            }
            .compatTint(AppTheme.success)
        }
        .padding(18)
        .compatBackground(AppTheme.consoleBackground, in: RoundedRectangle(cornerRadius: 20))
        .compatOverlay { AppCardBorder(cornerRadius: 20) }
    }

    private var suggestedCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("MÁY CHỦ PROXY GỢI Ý (1-CHẠM ÁP DỤNG)")
                .font(.system(size: 10, weight: .bold, design: .rounded))
                .tracking(1.2)
                .compatForegroundStyle(AppTheme.accentSoft)

            ForEach(suggestedProxies, id: \.0) { item in
                Button {
                    hostInput = item.1
                    portInput = item.2
                    typeSelection = item.3
                    saveSettings()
                } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(item.0)
                                .font(.system(size: 12.5, weight: .semibold))
                                .compatForegroundStyle(Color.white)
                            Text("\(item.3)://\(item.1):\(item.2)")
                                .font(.system(size: 11, design: .monospaced))
                                .compatForegroundStyle(AppTheme.subduedText)
                        }
                        Spacer()
                        Image(systemName: "arrow.down.circle.fill")
                            .font(.system(size: 16))
                            .compatForegroundStyle(AppTheme.accent)
                    }
                    .padding(12)
                    .compatBackground(Color.white.opacity(0.04), in: RoundedRectangle(cornerRadius: 12))
                    .compatOverlay { RoundedRectangle(cornerRadius: 12).strokeBorder(Color.white.opacity(0.08), lineWidth: 1) }
                }
                .buttonStyle(.plain)
            }
        }
        .padding(18)
        .compatBackground(AppTheme.consoleBackground, in: RoundedRectangle(cornerRadius: 20))
        .compatOverlay { AppCardBorder(cornerRadius: 20) }
    }

    private func loadSettings() {
        hostInput = proxy.host
        portInput = proxy.port
        typeSelection = proxy.proxyType
        userInput = proxy.username
        passInput = proxy.password
    }

    private func saveSettings() {
        proxy.host = hostInput.trimmingCharacters(in: .whitespacesAndNewlines)
        proxy.port = portInput.trimmingCharacters(in: .whitespacesAndNewlines)
        proxy.proxyType = typeSelection
        proxy.username = userInput.trimmingCharacters(in: .whitespacesAndNewlines)
        proxy.password = passInput.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func runPingTest() {
        isTesting = true
        testResult = nil
        proxy.testConnection { success, msg in
            isTesting = false
            isSuccess = success
            testResult = msg
        }
    }
}

// MARK: - PROXY PRESET MODS (AIM, CHAMS, MODSKIN)

enum ProxyModCategory: String, CaseIterable, Identifiable {
    case aim = "AIM"
    case chams = "CHAMS"
    case modskin = "MODSKIN"

    var id: String { rawValue }
    var title: String { rawValue }

    var iconName: String {
        switch self {
        case .aim: return "scope"
        case .chams: return "eye.fill"
        case .modskin: return "sparkles"
        }
    }
}

struct ProxyModOutfitSlot: Identifiable, Hashable {
    let id: String
    let label: String
    let value: String
    let iconName: String
}

struct ProxyModOutfitPreview {
    let assetName: String
    let headline: String
    let slots: [ProxyModOutfitSlot]

    init(
        assetName: String,
        headline: String,
        hair: String,
        mask: String,
        face: String,
        top: String,
        bottom: String,
        shoes: String,
        action: String
    ) {
        self.assetName = assetName
        self.headline = headline
        self.slots = [
            ProxyModOutfitSlot(id: "hair", label: "Tóc", value: hair, iconName: "sparkles"),
            ProxyModOutfitSlot(id: "mask", label: "Mặt nạ", value: mask, iconName: "theatermasks.fill"),
            ProxyModOutfitSlot(id: "face", label: "Khuôn mặt", value: face, iconName: "face.smiling"),
            ProxyModOutfitSlot(id: "top", label: "Áo", value: top, iconName: "tshirt.fill"),
            ProxyModOutfitSlot(id: "bottom", label: "Quần", value: bottom, iconName: "figure.walk"),
            ProxyModOutfitSlot(id: "shoes", label: "Giày", value: shoes, iconName: "shoeprints.fill"),
            ProxyModOutfitSlot(id: "action", label: "Hành động", value: action, iconName: "bolt.fill")
        ]
    }
}

struct ProxyModPreset: Identifiable {
    let id: UUID
    let category: ProxyModCategory
    let name: String
    let fileName: String
    let iconName: String
    let subtitle: String
    let detailDescription: String
    let outfitPreview: ProxyModOutfitPreview?

    init(
        id: UUID,
        category: ProxyModCategory,
        name: String,
        fileName: String,
        iconName: String,
        subtitle: String,
        detailDescription: String,
        outfitPreview: ProxyModOutfitPreview? = nil
    ) {
        self.id = id
        self.category = category
        self.name = name
        self.fileName = fileName
        self.iconName = iconName
        self.subtitle = subtitle
        self.detailDescription = detailDescription
        self.outfitPreview = outfitPreview
    }

    static func presets(for category: ProxyModCategory) -> [ProxyModPreset] {
        presets.filter { $0.category == category }
    }

    static let presets: [ProxyModPreset] = [
        ProxyModPreset(
            id: UUID(uuidString: "16A78656-EE0A-41F9-B0FA-5F9F44973BBE") ?? UUID(),
            category: .chams,
            name: "ANTENA",
            fileName: "Antena_PhucVN_FFVN.3105",
            iconName: "antenna.radiowaves.left.and.right",
            subtitle: "Antena định vị vị trí người chơi • Free Fire",
            detailDescription: "Hiển thị cột Antena định vị vị trí đối thủ từ khoảng cách xa trên bản đồ Free Fire."
        ),
        ProxyModPreset(
            id: UUID(uuidString: "DFC0AF84-76EF-49AF-9945-E8307FAE5C2B") ?? UUID(),
            category: .aim,
            name: "DRAG 85%",
            fileName: "AimDrag_85_PhucVN_FFVN.3105",
            iconName: "scope",
            subtitle: "Hỗ trợ kéo tâm Aim Drag 85% • Free Fire",
            detailDescription: "Tối ưu hóa độ nhạy và hỗ trợ thao tác kéo tâm chuẩn xác 85% khi giao tranh trong Free Fire."
        ),
        ProxyModPreset(
            id: UUID(uuidString: "B8192D12-7013-4420-8073-794D00FB4200") ?? UUID(),
            category: .chams,
            name: "CHAMS",
            fileName: "DinhVi_Chams_PhucVN_FFVN.3105",
            iconName: "eye.fill",
            subtitle: "Định vị Chams xuyên vật thể • Free Fire",
            detailDescription: "Làm nổi bật màu sắc mô hình nhân vật đối thủ xuyên qua các chướng ngại vật trong Free Fire."
        ),
        ProxyModPreset(
            id: UUID(uuidString: "855F300E-A213-45B6-8A14-D1EFA8D0F7AE") ?? UUID(),
            category: .chams,
            name: "DINHVI SUNG KEO",
            fileName: "DinhVi_Sung_PhucVN_FFVN.3105",
            iconName: "cross.circle.fill",
            subtitle: "Định vị súng và bom keo • Free Fire",
            detailDescription: "Hiển thị vị trí trang bị vũ khí, súng và bom keo trên bản đồ Free Fire."
        ),
        ProxyModPreset(
            id: UUID(uuidString: "C0CA95DF-CD18-4F4A-A3CD-56DA11324716") ?? UUID(),
            category: .aim,
            name: "AIM NECK",
            fileName: "Aim_Neck_PhucVN_FFVN.3105",
            iconName: "person.crop.circle.badge.checkmark",
            subtitle: "Hỗ trợ ghim tâm Aim Neck • Free Fire",
            detailDescription: "Tối ưu hóa độ nhạy và hỗ trợ ghim tâm vào vùng cổ đối thủ khi giao tranh trong Free Fire."
        ),
        ProxyModPreset(
            id: UUID(uuidString: "5A53E415-D850-4722-ADF3-1FAE7E73F9AB") ?? UUID(),
            category: .aim,
            name: "AIM NECK ANTENA",
            fileName: "AimNeck_Antena_PhucVN_FFVN.3105",
            iconName: "antenna.radiowaves.left.and.right",
            subtitle: "Hỗ trợ ghim tâm Aim Neck & Antena • Free Fire",
            detailDescription: "Kết hợp ghim tâm vùng cổ (Aim Neck) và cột Antena định vị vị trí đối thủ tầm xa trong Free Fire."
        ),
        ProxyModPreset(
            id: UUID(uuidString: "233DAE36-3734-4E2B-8C66-C491B540B4B5") ?? UUID(),
            category: .aim,
            name: "AIM DRAG ANTENA",
            fileName: "AimDrag_85_Antena_PhucVN_FFVN.3105",
            iconName: "scope",
            subtitle: "Hỗ trợ kéo tâm Aim Drag 85% & Antena • Free Fire",
            detailDescription: "Kết hợp trợ lực kéo tâm 85% (Aim Drag) và cột Antena định vị đối thủ tầm xa trong Free Fire."
        ),
        ProxyModPreset(
            id: UUID(uuidString: "F88B1A0A-E999-423E-88C3-220DF07F6F99") ?? UUID(),
            category: .aim,
            name: "AIM BODY",
            fileName: "AIM BODY FFVN (1).3105",
            iconName: "figure.stand",
            subtitle: "Hỗ trợ ghim tâm Aim Body • Free Fire",
            detailDescription: "Tối ưu hóa độ nhạy và hỗ trợ ghim tâm vùng thân (Aim Body) ổn định khi giao tranh trong Free Fire."
        ),
        ProxyModPreset(
            id: UUID(uuidString: "BF164A61-4897-4459-B7B7-4FC3F1182539") ?? UUID(),
            category: .aim,
            name: "AIM HEAD",
            fileName: "Aim_Head_PhucVN_FFVN (1).3105",
            iconName: "scope",
            subtitle: "Hỗ trợ ghim tâm Aim Head • Free Fire",
            detailDescription: "Tối ưu hóa độ nhạy và hỗ trợ ghim tâm chuẩn xác vùng đầu (Aim Head) trong Free Fire."
        ),
        ProxyModPreset(
            id: UUID(uuidString: "96A023B2-24D8-4933-B143-87BBC0E3B42C") ?? UUID(),
            category: .aim,
            name: "CÂN CHECK R8",
            fileName: "Can_Check_R8_PhucVN_FFVN.3105",
            iconName: "scope",
            subtitle: "Hỗ trợ kéo tâm Cân Check R8 • Free Fire",
            detailDescription: "Tối ưu hóa độ nhạy và hỗ trợ ghim tâm cân đối chuẩn R8 khi giao tranh trong Free Fire."
        ),
        ProxyModPreset(
            id: UUID(uuidString: "A7E3C914-8B2D-4F61-9C05-3D8E1A74B2F8") ?? UUID(),
            category: .aim,
            name: "CÂN CHECK R8 ANTENA",
            fileName: "Can_Check_R8_Antena_PhucVN_FFVN.3105",
            iconName: "antenna.radiowaves.left.and.right",
            subtitle: "Hỗ trợ kéo tâm Cân Check R8 & Antena • Free Fire",
            detailDescription: "Kết hợp tối ưu độ nhạy ghim tâm cân đối chuẩn R8 và cột Antena định vị đối thủ tầm xa trong Free Fire."
        ),
        ProxyModPreset(
            id: UUID(uuidString: "7EEDB6F5-3FE1-458C-B3A1-E39D72815AAA") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 1",
            fileName: "MODSKIN FFVN PHUCVN (1).3105",
            iconName: "sparkles",
            subtitle: "Đấu sĩ huyền thoại • Free Fire",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Đấu sĩ huyền thoại phối Lãng khách tím & Chiến thần dung nham.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_1",
                headline: "Đấu sĩ huyền thoại",
                hair: "Lãng khách tím",
                mask: "Chiến thần dung nham",
                face: "Xoá mặt",
                top: "Đấu sĩ huyền thoại",
                bottom: "Băng cướp đêm",
                shoes: "Xoá chân",
                action: "AWM"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "4070AFA4-A4D2-4758-A7E6-6818FDCD0397") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 2",
            fileName: "MODSKIN FFVN PHUCVN (2).3105",
            iconName: "sparkles",
            subtitle: "Cổ rùa đen • Free Fire",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Cổ rùa đen phối Lãng khách tím & Băng cướp đêm.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_2",
                headline: "Cổ rùa đen",
                hair: "Lãng khách tím",
                mask: "Chiến thần dung nham",
                face: "Xoá mặt",
                top: "Cổ rùa đen",
                bottom: "Băng cướp đêm",
                shoes: "Xoá chân",
                action: "AWM"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "20FF58CB-D69C-4714-AAC9-23AC249D5A30") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 3",
            fileName: "MODSKIN FFVN PHUCVN (3).3105",
            iconName: "sparkles",
            subtitle: "Đá bóng Đức • Free Fire",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Đá bóng Đức phối Thám hiểm hồng thiên & Bông gấu đỏ.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_3",
                headline: "Đá bóng Đức",
                hair: "Lãng khách tím",
                mask: "Chiến thần dung nham",
                face: "Xoá mặt",
                top: "Đá bóng Đức",
                bottom: "Thám hiểm hồng thiên",
                shoes: "Bông gấu đỏ",
                action: "AWM"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "7E0CDA42-4019-4958-A15C-24DCE1751464") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 4",
            fileName: "MODSKIN FFVN PHUCVN (4).3105",
            iconName: "sparkles",
            subtitle: "Da biker • Free Fire",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Da biker phối Chiến binh thỏ, Dép heo ú & Mặt nạ Chiến thần.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_4",
                headline: "Da biker • Chiến binh thỏ",
                hair: "Lãng khách tím",
                mask: "Chiến thần",
                face: "Mặc định (Alok)",
                top: "Da biker",
                bottom: "Chiến binh thỏ",
                shoes: "Dép heo ú",
                action: "AWM"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "83E9E9A7-67AC-4D87-823D-3778D897551E") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 5",
            fileName: "MODSKIN FFVN PHUCVN (5).3105",
            iconName: "sparkles",
            subtitle: "Thích khách kim long • Free Fire",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Thích khách kim long phối Lãng khách tím & Băng cướp đêm.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_5",
                headline: "Thích khách kim long",
                hair: "Lãng khách tím",
                mask: "FFWC / FFWS 2025",
                face: "Mặc định (Alok)",
                top: "Thích khách kim long",
                bottom: "Băng cướp đêm",
                shoes: "Xoá chân",
                action: "AWM"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "0A71E198-1556-44DE-8BAD-BA75E8BCEE26") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 6",
            fileName: "ModSkin_Alok_FFVN_PhucVN (8).3105",
            iconName: "sparkles",
            subtitle: "Quái nhân hư không Đen • Alok",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Quái nhân hư không Black phối Sứ giả ác ma & hiệu ứng Gia nhập chinh phục.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_6",
                headline: "Quái nhân hư không Black",
                hair: "Lãng khách tím",
                mask: "Sứ giả ác ma",
                face: "Tiệc cuồng loạn",
                top: "Quái nhân hư không black",
                bottom: "Quái nhân hư không black",
                shoes: "Xoá chân",
                action: "Gia nhập chinh phục"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "2C3DD07B-C506-41C5-9F61-7FEB5C7ECE0F") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 7",
            fileName: "ModSkin_Alok_FFVN_PhucVN (9).3105",
            iconName: "sparkles",
            subtitle: "Quái nhân hư không Xanh • Alok",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Quái nhân hư không Blue phối Sứ giả ác ma & hiệu ứng Gia nhập chinh phục.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_7",
                headline: "Quái nhân hư không Blue",
                hair: "Lãng khách tím",
                mask: "Sứ giả ác ma",
                face: "Tiệc cuồng loạn",
                top: "Quái nhân hư không blue",
                bottom: "Quái nhân hư không blue",
                shoes: "Xoá chân",
                action: "Gia nhập chinh phục"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "7E064670-4867-4633-984C-BDFA2ECB0638") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 8",
            fileName: "ModSkin_Alok_FFVN_PhucVN (10).3105",
            iconName: "sparkles",
            subtitle: "Quái nhân hư không Trắng • Alok",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Quái nhân hư không White phối Sứ giả ác ma & hiệu ứng Gia nhập chinh phục.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_8",
                headline: "Quái nhân hư không White",
                hair: "Lãng khách tím",
                mask: "Sứ giả ác ma",
                face: "Tiệc cuồng loạn",
                top: "Quái nhân hư không white",
                bottom: "Quái nhân hư không white",
                shoes: "Xoá chân",
                action: "Gia nhập chinh phục"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "F3D16303-DBF6-4C45-8CA2-8FCEB25C5F2E") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 9",
            fileName: "ModSkin_Alok_FFVN_PhucVN (11).3105",
            iconName: "sparkles",
            subtitle: "Quái nhân hư không • Alok",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Quái nhân hư không nguyên bản phối Sứ giả ác ma & Gia nhập chinh phục.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_9",
                headline: "Quái nhân hư không",
                hair: "Lãng khách tím",
                mask: "Sứ giả ác ma",
                face: "Tiệc cuồng loạn",
                top: "Quái nhân hư không",
                bottom: "Quái nhân hư không",
                shoes: "Xoá chân",
                action: "Gia nhập chinh phục"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "EA4C94C3-5138-43B9-BC0C-1224E51932AB") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 10",
            fileName: "ModSkin_Alok_FFVN_PhucVN (12).3105",
            iconName: "sparkles",
            subtitle: "Đá bóng Anh • Ác nhân bọ cạp",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Đá bóng Anh & Đồng phục Anh phối Lãng khách tím, kèm hành động Ác nhân bọ cạp.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_10",
                headline: "Đá bóng Anh",
                hair: "Lãng khách tím",
                mask: "Sứ giả ác ma",
                face: "Tiệc cuồng loạn",
                top: "Đá bóng Anh",
                bottom: "Đồng phục Anh",
                shoes: "Xoá chân",
                action: "Ác nhân bọ cạp"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "D56CDD0E-4977-4A76-9123-9BF615D6FF00") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 11",
            fileName: "ModSkin_Alok_FFVN_PhucVN (13).3105",
            iconName: "sparkles",
            subtitle: "Đá bóng Peru • Triệu hồi cuồng long",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Đá bóng Peru phối Đồng phục Anh & hành động Triệu hồi cuồng long.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_11",
                headline: "Đá bóng Peru",
                hair: "Lãng khách tím",
                mask: "Sứ giả ác ma",
                face: "Tiệc cuồng loạn",
                top: "Đá bóng Peru",
                bottom: "Đồng phục Anh",
                shoes: "Xoá chân",
                action: "Triệu hồi cuồng long"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "DE2D6B30-FF31-408C-A4ED-8291292880D1") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 12",
            fileName: "ModSkin_Alok_FFVN_PhucVN (14).3105",
            iconName: "sparkles",
            subtitle: "Ngủ thánh phồng • Angelic Neon",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Ngủ thánh phồng phối quần Angelic Neon & Triệu hồi cuồng long.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_12",
                headline: "Ngủ thánh phồng • Angelic Neon",
                hair: "Lãng khách tím",
                mask: "Sứ giả ác ma",
                face: "Tiệc cuồng loạn",
                top: "Ngủ thánh phồng",
                bottom: "Angelic Neon",
                shoes: "Xoá chân",
                action: "Triệu hồi cuồng long"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "925050B3-F553-4FF4-B873-14714C818F23") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 13",
            fileName: "ModSkin_Alok_FFVN_PhucVN (15).3105",
            iconName: "sparkles",
            subtitle: "Thủ lĩnh binh đoàn • Booyah phong cách",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Set Thủ lĩnh binh đoàn phối Băng cướp đêm & Booyah phong cách.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_13",
                headline: "Thủ lĩnh binh đoàn",
                hair: "Lãng khách tím",
                mask: "Sứ giả ác ma",
                face: "Tiệc cuồng loạn",
                top: "Thủ lĩnh binh đoàn",
                bottom: "Băng cướp đêm",
                shoes: "Xoá chân",
                action: "Booyah phong cách"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "C406BBD2-CCE4-41A7-BECA-B30E2D2FF4EF") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 14",
            fileName: "ModSkin_Alok_FFVN_PhucVN (16).3105",
            iconName: "sparkles",
            subtitle: "Người nhện Full Set • Alok",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Bộ giáp Người nhện nguyên bộ kèm hành động Vô lượng thời không.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_14",
                headline: "Người nhện Full Set",
                hair: "Người nhện full set",
                mask: "Xoá nạ",
                face: "Xoá mặt",
                top: "Xoá áo",
                bottom: "Xoá quần",
                shoes: "Xoá chân",
                action: "Vô lượng thời không"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "91809AB9-2E8D-410C-877F-97F4CCC45CA4") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 15",
            fileName: "ModSkin_Alok_FFVN_PhucVN (17).3105",
            iconName: "sparkles",
            subtitle: "Captain America Full Set • Alok",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Bộ giáp Captain America nguyên bộ kèm hành động Vô lượng thời không.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_15",
                headline: "Captain America Full Set",
                hair: "Captain America full set",
                mask: "Xoá nạ",
                face: "Xoá mặt",
                top: "Xoá áo",
                bottom: "Xoá quần",
                shoes: "Xoá chân",
                action: "Vô lượng thời không"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "904F273C-EE41-4D64-9DE8-1529C169C793") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 16",
            fileName: "ModSkin_Alok_FFVN_PhucVN (18).3105",
            iconName: "sparkles",
            subtitle: "Mordecai Full Set • Alok",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Bộ nhân vật Mordecai nguyên bộ kèm hành động Vô lượng thời không.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_16",
                headline: "Mordecai Full Set",
                hair: "Mordecai",
                mask: "Mordecai",
                face: "Xoá mặt",
                top: "Xoá áo",
                bottom: "Xoá quần",
                shoes: "Xoá chân",
                action: "Vô lượng thời không"
            )
        ),
        ProxyModPreset(
            id: UUID(uuidString: "C9B1F6A4-8CF3-4953-BE76-417B3B67F14C") ?? UUID(),
            category: .modskin,
            name: "MODSKIN 17",
            fileName: "ModSkin_Alok_FFVN_PhucVN (19).3105",
            iconName: "sparkles",
            subtitle: "Bushido cao cấp Full Set • Alok",
            detailDescription: "Gói Mod Skin Alok Free Fire VN • Trọn bộ Bushido cao cấp phối Lãng khách tím & Vô lượng thời không.",
            outfitPreview: ProxyModOutfitPreview(
                assetName: "modskin_preview_17",
                headline: "Bushido cao cấp Full Set",
                hair: "Lãng khách tím",
                mask: "Bushido cao cấp",
                face: "Tiệc cuồng loạn",
                top: "Bushido cao cấp",
                bottom: "Bushido cao cấp",
                shoes: "Bushido cao cấp",
                action: "Vô lượng thời không"
            )
        )
    ]

    func loadData() -> Data? {
        let baseName = (fileName as NSString).deletingPathExtension
        let ext = (fileName as NSString).pathExtension

        // 1. Check in Bundle.main resource
        if let url = Bundle.main.url(forResource: baseName, withExtension: ext),
           let data = try? Data(contentsOf: url) {
            return data
        }

        // 2. Check directly in Bundle.main root
        let bundleDirectURL = Bundle.main.bundleURL.appendingPathComponent(fileName)
        if let data = try? Data(contentsOf: bundleDirectURL) {
            return data
        }

        // 3. Scan all .3105 files in Bundle.main by packageID
        if let bundleURLs = Bundle.main.urls(forResourcesWithExtension: "3105", subdirectory: nil) {
            for bURL in bundleURLs {
                if let d = try? Data(contentsOf: bURL),
                   let summary = try? PatchPackageCodec.inspect(d),
                   summary.packageID == id {
                    return d
                }
            }
        }

        // 4. Check Application Support / PatchProjects
        if let root = try? PatchProjectLibrary.packageRootURL() {
            let rootURL = root.appendingPathComponent(fileName)
            if let data = try? Data(contentsOf: rootURL) {
                return data
            }
            if let items = try? FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil) {
                for itemURL in items where itemURL.pathExtension.lowercased() == "3105" {
                    if let d = try? Data(contentsOf: itemURL),
                       let summary = try? PatchPackageCodec.inspect(d),
                       summary.packageID == id {
                        return d
                    }
                }
            }
        }

        // 5. Check Documents
        if let docURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first?.appendingPathComponent(fileName),
           let data = try? Data(contentsOf: docURL) {
            return data
        }

        return nil
    }
}

struct ProxyModPresetDetailView: View {
    let mod: ProxyModPreset
    var onModified: () -> Void = {}

    @ObservedObject private var keyAuth = KeyAuthManager.shared
    @State private var isWorking = false
    @State private var alertTitle = ""
    @State private var alertMessage = ""
    @State private var showAlert = false
    @State private var showApplyConfirm = false
    @State private var showRestoreConfirm = false
    @State private var statusToggle = false
    @State private var showOutfitZoom = false

    private var receipt: PatchTransactionReceipt? {
        DevicePatchService.latestReceipt(projectID: mod.id)
    }

    private var isApplied: Bool {
        receipt != nil
    }

    private var modStatus: V3PresetStatus? {
        keyAuth.presetStatus(for: mod.fileName)
    }

    private var isMaintenance: Bool {
        modStatus?.isMaintenance ?? false
    }

    private var maintenanceMessage: String {
        let msg = modStatus?.message.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return msg.isEmpty
            ? "File mod này hiện đang được Admin tạm bảo trì để cập nhật. Vui lòng chọn tính năng khác hoặc quay lại sau."
            : msg
    }

    var body: some View {
        List {
            Section {
                VStack(spacing: 12) {
                    AppRowIcon(
                        systemName: mod.iconName,
                        tint: isMaintenance ? Color.orange : (isApplied ? AppTheme.success : AppTheme.accent),
                        symbolSize: 28,
                        frameSize: 64
                    )
                    Text(mod.name)
                        .font(.system(size: 24, weight: .bold, design: .rounded))
                        .compatForegroundStyle(Color.white)

                    HStack(spacing: 8) {
                        Text(isMaintenance ? "ĐANG BẢO TRÌ" : "ĐANG ỔN ĐỊNH")
                            .font(.system(size: 11, weight: .bold))
                            .compatForegroundStyle(isMaintenance ? Color.orange : AppTheme.success)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .compatBackground((isMaintenance ? Color.orange : AppTheme.success).opacity(0.16), in: Capsule())

                        Text(isApplied ? "ĐÃ ÁP DỤNG MOD" : "FILE GỐC CHƯA MOD")
                            .font(.system(size: 11, weight: .bold))
                            .compatForegroundStyle(isApplied ? AppTheme.success : AppTheme.subduedText)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .compatBackground((isApplied ? AppTheme.success : Color.white).opacity(0.12), in: Capsule())
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .listRowBackground(Color.clear)
                .compatListRowSeparatorHidden()
            }

            if isMaintenance {
                Section(header: Text("THÔNG BÁO BẢO TRÌ")) {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "wrench.and.screwdriver.fill")
                            .compatForegroundStyle(Color.orange)
                            .padding(.top, 2)
                        Text(maintenanceMessage)
                            .font(.subheadline)
                            .compatForegroundStyle(Color.orange)
                            .lineSpacing(3)
                    }
                }
            }

            Section(header: Text("THÔNG TIN BẢN MOD")) {
                HStack {
                    Text("Tên tính năng")
                        .compatForegroundStyle(Color.secondary)
                    Spacer()
                    Text(mod.name)
                        .font(.subheadline.weight(.semibold))
                        .compatForegroundStyle(Color.primary)
                }
                HStack {
                    Text("Tệp cấu hình")
                        .compatForegroundStyle(Color.secondary)
                    Spacer()
                    Text(mod.fileName)
                        .font(.system(size: 12, design: .monospaced))
                        .compatForegroundStyle(Color.primary)
                }
                HStack {
                    Text("Trò chơi mục tiêu")
                        .compatForegroundStyle(Color.secondary)
                    Spacer()
                    Text("Free Fire (FFVN)")
                        .font(.subheadline.weight(.medium))
                        .compatForegroundStyle(AppTheme.accent)
                }
                HStack {
                    Text("Tình trạng file mod")
                        .compatForegroundStyle(Color.secondary)
                    Spacer()
                    HStack(spacing: 6) {
                        Circle()
                            .fill(isMaintenance ? Color.orange : AppTheme.success)
                            .frame(width: 8, height: 8)
                        Text(isMaintenance ? "Đang bảo trì" : "Đang ổn định")
                            .font(.subheadline.weight(.medium))
                            .compatForegroundStyle(isMaintenance ? Color.orange : AppTheme.success)
                    }
                }
                HStack {
                    Text("Trạng thái cài đặt")
                        .compatForegroundStyle(Color.secondary)
                    Spacer()
                    HStack(spacing: 6) {
                        Circle()
                            .fill(isApplied ? AppTheme.success : Color.gray)
                            .frame(width: 8, height: 8)
                        Text(isApplied ? "Đang kích hoạt" : "Chưa kích hoạt")
                            .font(.subheadline.weight(.medium))
                            .compatForegroundStyle(isApplied ? AppTheme.success : Color.secondary)
                    }
                }
            }

            Section(header: Text("MÔ TẢ TÍNH NĂNG")) {
                Text(mod.detailDescription)
                    .font(.subheadline)
                    .compatForegroundStyle(Color.secondary)
                    .lineSpacing(4)
            }

            Section(
                footer: Text("Khi áp dụng, hệ thống sẽ tự động sao lưu dữ liệu gốc của game. Bạn có thể gạt công tắc Bật/Tắt hoặc nhấn 'Áp dụng' / 'Khôi phục file gốc' bất cứ lúc nào.")
                    .font(.caption2)
                    .compatForegroundStyle(AppTheme.subduedText)
            ) {
                PatchApplyToggleRow(
                    isApplied: isApplied,
                    isWorking: isWorking,
                    isMaintenance: isMaintenance,
                    offTitle: "Bật / Tắt Mod",
                    onTitle: "Đang bật mod (Áp dụng)",
                    offSubtitle: "Gạt bật để áp dụng vào Free Fire",
                    onSubtitle: "Gạt tắt để khôi phục file gốc",
                    workingApplySubtitle: "Đang áp dụng vào Free Fire...",
                    workingRestoreSubtitle: "Đang khôi phục file gốc...",
                    onToggle: { enable in
                        if enable {
                            guard !isApplied else { return }
                            if isMaintenance {
                                alertTitle = "File mod đang bảo trì"
                                alertMessage = maintenanceMessage
                                showAlert = true
                            } else {
                                applyMod()
                            }
                        } else {
                            guard isApplied else { return }
                            restoreMod()
                        }
                    }
                )

                Button {
                    showApplyConfirm = true
                } label: {
                    HStack {
                        Label(isMaintenance ? "Đang bảo trì (tạm khóa)" : "Áp dụng", systemImage: isMaintenance ? "wrench.and.screwdriver.fill" : "checkmark.shield.fill")
                            .font(.body.weight(.semibold))
                        Spacer()
                        if isWorking {
                            ProgressView()
                                .compatProgressTint(AppTheme.accent)
                        }
                    }
                    .compatForegroundStyle((isApplied || isMaintenance) ? Color.gray : AppTheme.accent)
                }
                .disabled(isWorking || isApplied || isMaintenance)

                CompatRoleButton(role: .destructive) {
                    showRestoreConfirm = true
                } label: {
                    Label("Khôi phục file gốc", systemImage: "arrow.uturn.backward.circle.fill")
                        .font(.body.weight(.semibold))
                }
                .disabled(isWorking || !isApplied)
            }

            if let preview = mod.outfitPreview {
                Section(header: Text("XEM TRƯỚC BỘ ĐỒ")) {
                    ProxyModOutfitPreviewCard(
                        modName: mod.name,
                        preview: preview,
                        accent: isMaintenance ? Color.orange : (isApplied ? AppTheme.success : AppTheme.accent),
                        onTapPreview: {
                            DevHaptics.light()
                            showOutfitZoom = true
                        }
                    )
                    .listRowInsets(EdgeInsets(top: 6, leading: 0, bottom: 6, trailing: 0))
                    .listRowBackground(Color.clear)
                    .compatListRowSeparatorHidden()
                }
            }

            Section {
                Color.clear
                    .frame(height: 85)
                    .listRowBackground(Color.clear)
                    .compatListRowSeparatorHidden()
            }
        }
        .listStyle(.insetGrouped)
        .compatSafeAreaInset(edge: .bottom) {
            Color.clear.frame(height: 30)
        }
        .navigationTitle(mod.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                if isWorking {
                    ProgressView()
                }
            }
        }
        .compatConfirmationDialog(
            "Áp dụng \(mod.name)",
            isPresented: $showApplyConfirm,
            titleVisibility: .visible,
            message: "Hệ thống sẽ sao lưu file gốc và áp dụng bản mod \(mod.name) vào Free Fire.",
            actions: [
                CompatActionItem("Áp dụng ngay") { applyMod() },
                CompatActionItem("Huỷ", role: .cancel)
            ]
        )
        .compatConfirmationDialog(
            "Khôi phục file gốc",
            isPresented: $showRestoreConfirm,
            titleVisibility: .visible,
            message: "Bạn có chắc muốn khôi phục lại dữ liệu gốc của Free Fire cho tính năng \(mod.name)?",
            actions: [
                CompatActionItem("Khôi phục file gốc", role: .destructive) { restoreMod() },
                CompatActionItem("Huỷ", role: .cancel)
            ]
        )
        .compatAlert(
            alertTitle,
            isPresented: $showAlert,
            message: alertMessage,
            actions: [
                CompatActionItem("OK", role: .cancel)
            ]
        )
        .sheet(isPresented: $showOutfitZoom) {
            if let preview = mod.outfitPreview {
                ProxyModOutfitFullscreenSheet(modName: mod.name, preview: preview)
            }
        }
    }

    private func applyMod() {
        guard !isWorking else { return }
        if isMaintenance {
            alertTitle = "File mod đang bảo trì"
            alertMessage = maintenanceMessage
            showAlert = true
            return
        }
        guard let ticket = KeyAuthManager.shared.activeVerifiedTicket else {
            alertTitle = "Yêu cầu xác thực"
            alertMessage = "Phiên bản quyền không hợp lệ hoặc đã hết hạn. Vui lòng xác thực lại Key."
            showAlert = true
            return
        }
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                guard let data = mod.loadData() else {
                    await MainActor.run {
                        isWorking = false
                        alertTitle = "Lỗi tệp tin"
                        alertMessage = "Không thể đọc tệp \(mod.fileName). Vui lòng đảm bảo tệp đã được đưa vào ứng dụng."
                        showAlert = true
                    }
                    return
                }

                let decoded = try PatchPackageCodec.isV4(data)
                    ? PatchPackageCodec.decodeV4(data, ticket: ticket)
                    : PatchPackageCodec.decode(data, password: nil)
                var secureProject = decoded.project
                secureProject.isPrivate = true
                _ = try DevicePatchService.apply(project: secureProject)
                for idx in secureProject.rules.indices {
                    secureWipeData(&secureProject.rules[idx].replacementData)
                }
                var ck = decoded.contentKey
                secureWipeData(&ck)
                await MainActor.run {
                    isWorking = false
                    statusToggle.toggle()
                    onModified()
                    alertTitle = "Thành công"
                    alertMessage = "Đã áp dụng \(mod.name) vào Free Fire thành công!"
                    showAlert = true
                }
            } catch let error as PatchPackageError {
                await MainActor.run {
                    isWorking = false
                    statusToggle.toggle()
                    alertTitle = "Không thể áp dụng"
                    switch error {
                    case .targetAppUnavailable:
                        alertMessage = "Không tìm thấy game Free Fire (FFVN) trên thiết bị!"
                    case .targetAppAccessDenied(_, let detail):
                        alertMessage = detail
                    case .projectAlreadyApplied:
                        alertMessage = "Bản mod \(mod.name) đã được áp dụng trước đó rồi."
                    case .targetOccupied(let target):
                        alertMessage = "Tệp đích đang bị chiếm bởi một bản mod khác: \(target)."
                    case .invalidPasswordOrCorruptedPackage:
                        alertMessage = "Không thể giải mã file mod từ máy chủ (có thể file vừa chuyển sang Bảo trì hoặc server chưa cập nhật khóa mới). Hãy thử đóng mở lại app."
                    default:
                        alertMessage = "Lỗi: \(error)"
                    }
                    showAlert = true
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    statusToggle.toggle()
                    alertTitle = "Lỗi không xác định"
                    alertMessage = error.localizedDescription
                    showAlert = true
                }
            }
        }
    }

    private func restoreMod() {
        guard let currentReceipt = receipt, !isWorking else { return }
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                try DevicePatchService.restore(receipt: currentReceipt, allowChangedTargets: true)
                await MainActor.run {
                    isWorking = false
                    statusToggle.toggle()
                    onModified()
                    alertTitle = "Thành công"
                    alertMessage = "Đã khôi phục file gốc cho \(mod.name) thành công!"
                    showAlert = true
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    statusToggle.toggle()
                    alertTitle = "Khôi phục thất bại"
                    alertMessage = error.localizedDescription
                    showAlert = true
                }
            }
        }
    }
}

private struct RestoreAllFeedback: Identifiable {
    let id = UUID()
    let title: String
    let message: String
}

private struct PatchApplyToggleRow: View {
    let isApplied: Bool
    let isWorking: Bool
    let isMaintenance: Bool
    let offTitle: String
    let onTitle: String
    let offSubtitle: String
    let onSubtitle: String
    let workingApplySubtitle: String
    let workingRestoreSubtitle: String
    let onToggle: (Bool) -> Void

    private var showMaintenanceLock: Bool {
        isMaintenance && !isApplied
    }

    var body: some View {
        Toggle(isOn: Binding(
            get: { isApplied },
            set: { enable in
                guard !isWorking else { return }
                DevHaptics.light()
                onToggle(enable)
            }
        )) {
            HStack(spacing: 10) {
                Image(systemName: isApplied ? "power.circle.fill" : "power.circle")
                    .font(.system(size: 20, weight: .semibold))
                    .compatForegroundStyle(showMaintenanceLock ? Color.orange : (isApplied ? AppTheme.success : AppTheme.accent))
                VStack(alignment: .leading, spacing: 2) {
                    Text(isApplied ? onTitle : (isMaintenance ? "Đang bảo trì (tạm khóa)" : offTitle))
                        .font(.body.weight(.semibold))
                        .compatForegroundStyle(showMaintenanceLock ? Color.orange : Color.primary)
                    Text(
                        isWorking
                            ? (isApplied ? workingRestoreSubtitle : workingApplySubtitle)
                            : (isApplied ? onSubtitle : offSubtitle)
                    )
                    .font(.caption)
                    .compatForegroundStyle(isApplied ? AppTheme.success : Color.secondary)
                }
            }
        }
        .compatTint(AppTheme.success)
        .disabled(isWorking || showMaintenanceLock)
    }
}

private struct ProxyModOutfitPreviewCard: View {
    let modName: String
    let preview: ProxyModOutfitPreview
    let accent: Color
    let onTapPreview: () -> Void

    private let columns = [
        GridItem(.flexible(), spacing: 8),
        GridItem(.flexible(), spacing: 8)
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Label("ALOK • PHỐI ĐỒ 3D", systemImage: "figure.stand")
                    .font(.system(size: 11, weight: .bold, design: .rounded))
                    .compatForegroundStyle(AppTheme.silverGlow)
                Spacer()
                Button(action: onTapPreview) {
                    HStack(spacing: 4) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 11, weight: .semibold))
                        Text("Phóng to")
                            .font(.system(size: 11, weight: .semibold, design: .rounded))
                    }
                    .compatForegroundStyle(accent)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .compatBackground(accent.opacity(0.14), in: Capsule())
                }
                .buttonStyle(.plain)
            }

            Button(action: onTapPreview) {
                ZStack {
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(DevUIStyle.recessedSlot)
                    RadialGradient(
                        colors: [
                            accent.opacity(0.24),
                            Color(red: 0.14, green: 0.18, blue: 0.28).opacity(0.20),
                            Color.clear
                        ],
                        center: .center,
                        startRadius: 12,
                        endRadius: 165
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))

                    VStack(spacing: 8) {
                        Image(preview.assetName)
                            .resizable()
                            .scaledToFit()
                            .frame(maxWidth: .infinity)
                            .frame(height: 280)
                            .shadow(color: .black.opacity(0.55), radius: 14, x: 0, y: 10)

                        HStack(spacing: 6) {
                            PulseLED(color: accent, size: 6)
                            Text(preview.headline)
                                .font(.system(size: 13.5, weight: .bold, design: .rounded))
                                .compatForegroundStyle(Color.white)
                                .lineLimit(1)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 5)
                        .compatBackground(Color.black.opacity(0.45), in: Capsule())
                    }
                    .padding(.vertical, 12)
                    .padding(.horizontal, 10)
                }
                .overlay(
                    SpecularRimBorder(cornerRadius: 16, color: accent, topOpacity: 0.28, midOpacity: 0.08, bottomOpacity: 0.02)
                )
            }
            .buttonStyle(.plain)

            VStack(alignment: .leading, spacing: 8) {
                Text("CHI TIẾT TRANG BỊ • \(modName)")
                    .font(.system(size: 10.5, weight: .bold, design: .rounded))
                    .tracking(0.6)
                    .compatForegroundStyle(AppTheme.subduedText)

                LazyVGrid(columns: columns, spacing: 8) {
                    ForEach(preview.slots) { slot in
                        outfitSlotRow(slot)
                    }
                }
            }
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .fill(DevUIStyle.cardBase)
        )
        .overlay(
            SpecularRimBorder(cornerRadius: 18)
        )
    }

    private func outfitSlotRow(_ slot: ProxyModOutfitSlot) -> some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: CompatSymbol.resolve(slot.iconName))
                .font(.system(size: 12, weight: .semibold))
                .compatForegroundStyle(accent)
                .frame(width: 22, height: 22)
                .compatBackground(accent.opacity(0.12), in: RoundedRectangle(cornerRadius: 7, style: .continuous))

            VStack(alignment: .leading, spacing: 1) {
                Text(slot.label)
                    .font(.system(size: 10, weight: .medium))
                    .compatForegroundStyle(AppTheme.subduedText)
                Text(slot.value)
                    .font(.system(size: 12, weight: .semibold, design: .rounded))
                    .compatForegroundStyle(Color.white)
                    .lineLimit(2)
                    .minimumScaleFactor(0.82)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .fill(DevUIStyle.recessedSlot)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(AppTheme.hairline, lineWidth: 0.7)
        )
    }
}

private struct ProxyModOutfitFullscreenSheet: View {
    let modName: String
    let preview: ProxyModOutfitPreview

    @Environment(\.presentationMode) private var presentationMode
    @State private var scale: CGFloat = 1.0
    @State private var steadyScale: CGFloat = 1.0

    var body: some View {
        CompatNavigationStack {
            ZStack {
                DevUIStyle.canvas.ignoresSafeArea()
                RadialGradient(
                    colors: [
                        Color(red: 0.18, green: 0.24, blue: 0.36).opacity(0.35),
                        Color.clear
                    ],
                    center: .center,
                    startRadius: 20,
                    endRadius: 340
                )
                .ignoresSafeArea()

                VStack(spacing: 14) {
                    Spacer(minLength: 4)
                    Image(preview.assetName)
                        .resizable()
                        .scaledToFit()
                        .scaleEffect(scale)
                        .gesture(
                            MagnificationGesture()
                                .onChanged { val in
                                    scale = min(max(steadyScale * val, 1.0), 3.2)
                                }
                                .onEnded { _ in
                                    steadyScale = scale
                                }
                        )
                        .onTapGesture(count: 2) {
                            withAnimation(.spring(response: 0.28, dampingFraction: 0.8)) {
                                if scale > 1.05 {
                                    scale = 1.0
                                    steadyScale = 1.0
                                } else {
                                    scale = 2.0
                                    steadyScale = 2.0
                                }
                            }
                        }
                    Spacer(minLength: 4)
                    VStack(spacing: 4) {
                        Text(preview.headline)
                            .font(.system(size: 17, weight: .bold, design: .rounded))
                            .compatForegroundStyle(Color.white)
                        Text("Chạm đúp hoặc dùng 2 ngón để phóng to / thu nhỏ bộ đồ")
                            .font(.caption2)
                            .compatForegroundStyle(AppTheme.subduedText)
                    }
                    .padding(.bottom, 16)
                }
                .padding(.horizontal, 16)
            }
            .navigationTitle(modName)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Đóng") {
                        presentationMode.wrappedValue.dismiss()
                    }
                    .compatForegroundStyle(Color.white)
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}
