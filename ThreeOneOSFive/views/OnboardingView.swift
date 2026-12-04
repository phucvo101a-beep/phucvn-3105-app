import SwiftUI

private enum OnboardingStep: Int, CaseIterable {
    case welcome = 0, versions, install

    var next: OnboardingStep? { Self(rawValue: rawValue + 1) }
    var prev: OnboardingStep? { Self(rawValue: rawValue - 1) }
}

private enum OnboardingNavigationDirection {
    case forward
    case backward
}

struct OnboardingView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var step: OnboardingStep = .welcome
    @State private var navigationDirection: OnboardingNavigationDirection = .forward
    var onComplete: () -> Void

    private var language: AppLanguage { .vietnamese }
    private var motionAnimation: Animation? {
        reduceMotion ? nil : .easeInOut(duration: 0.24)
    }

    var body: some View {
        ZStack {
            AppPageBackground()

            VStack(spacing: 0) {
                header
                pageContent
            }
        }
        .compatSafeAreaInset(edge: .bottom, spacing: 0) {
            controls
        }
        .compatTint(AppTheme.accent)
    }

    private var header: some View {
        VStack(spacing: 10) {
            HStack(spacing: 6) {
                ForEach(OnboardingStep.allCases, id: \.rawValue) { s in
                    Capsule()
                        .fill(s.rawValue <= step.rawValue ? AppTheme.accent : Color.secondary.opacity(0.22))
                        .frame(height: 4)
                        .frame(maxWidth: s == step ? 28 : 18)
                        .animation(motionAnimation, value: step)
                        .accessibilityHidden(true)
                }
            }
            .frame(maxWidth: 560)
            .padding(.horizontal, 20)

            Text(language.text("onboarding.step", "\(step.rawValue + 1)", "\(OnboardingStep.allCases.count)"))
                .font(.caption.weight(.medium))
                .compatForegroundStyle(Color.secondary)
                .compatClampDynamicTypeSizeToXXXLarge()
        }
        .padding(.top, 16)
        .padding(.bottom, 8)
        .frame(maxWidth: .infinity)
    }

    @ViewBuilder
    private var pageContent: some View {
        ZStack {
            ForEach(OnboardingStep.allCases, id: \.rawValue) { s in
                if s == step {
                    ScrollView(.vertical, showsIndicators: false) {
                        page(for: s)
                            .frame(maxWidth: 560)
                            .frame(maxWidth: .infinity)
                            .padding(.horizontal, 20)
                            .padding(.top, 12)
                            .padding(.bottom, 28)
                    }
                    .transition(pageTransition)
                    .id(s.rawValue)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .clipped()
    }

    private var pageTransition: AnyTransition {
        guard !reduceMotion else { return .opacity }
        let insertionEdge: Edge = navigationDirection == .forward ? .trailing : .leading
        let removalEdge: Edge = navigationDirection == .forward ? .leading : .trailing
        return .asymmetric(
            insertion: .move(edge: insertionEdge).combined(with: .opacity),
            removal: .move(edge: removalEdge).combined(with: .opacity)
        )
    }

    @ViewBuilder
    private func page(for s: OnboardingStep) -> some View {
        switch s {
        case .welcome: welcomePage
        case .versions: versionsPage
        case .install: installPage
        }
    }

    private var welcomePage: some View {
        VStack(spacing: 18) {
            AppLogo(size: 104)
            Text(AppBrand.name)
                .font(.system(size: 25, weight: .heavy, design: .rounded))
                .tracking(-0.6)
                .compatForegroundStyle(Color.primary)

            VStack(spacing: 9) {
                Text(language.text("onboarding.welcome_title"))
                    .font(.title2.weight(.bold))
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                Text(language.text("onboarding.welcome_message"))
                    .font(.subheadline)
                    .compatForegroundStyle(Color.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Text(language.text("onboarding.welcome_badge"))
                .font(.caption.weight(.semibold))
                .compatForegroundStyle(AppTheme.accentSoft)
                .padding(.horizontal, 13)
                .padding(.vertical, 8)
                .compatBackground(AppTheme.elevatedBackground, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .compatOverlay {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(AppTheme.hairline, lineWidth: 1)
                }
        }
        .frame(maxWidth: .infinity, alignment: .top)
        .padding(.top, 24)
    }

    private var versionsPage: some View {
        VStack(spacing: 20) {
            featureIcon(systemName: CompatSymbol.resolve("iphone.gen2"), color: AppTheme.accent)

            VStack(spacing: 8) {
                Text(language.text("onboarding.versions_title"))
                    .font(.title3.weight(.bold))
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                Text(language.text("onboarding.versions_subtitle"))
                    .font(.subheadline)
                    .compatForegroundStyle(Color.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }

            VStack(alignment: .leading, spacing: 8) {
                versionRow(icon: "checkmark.circle.fill", title: "iOS 14", value: ExploitSupportPolicy.verifiedIOS14Range, color: .green)
                versionRow(icon: "exclamationmark.triangle.fill", title: "iOS 15", value: ExploitSupportPolicy.verifiedIOS15Range, color: .orange)
                versionRow(icon: "checkmark.circle.fill", title: "iOS 16", value: ExploitSupportPolicy.verifiedIOS16Range, color: .green)
                versionRow(icon: "checkmark.circle.fill", title: "iOS 17", value: ExploitSupportPolicy.verifiedIOS17Range, color: .green)
                versionRow(icon: "checkmark.circle.fill", title: "iOS 18", value: ExploitSupportPolicy.verifiedIOS18Range, color: .green)
                versionRow(icon: "checkmark.circle.fill", title: "iOS 26", value: ExploitSupportPolicy.verifiedIOS26Range, color: .green)
                versionRow(icon: "checkmark.circle.fill", title: "iOS 27", value: ExploitSupportPolicy.verifiedIOS27Range, color: .green)
            }

            let v = AppInfo.versionTuple
            let isCurrentDeviceSupported = ExploitSupportPolicy.isSupported(
                major: v.major,
                minor: v.minor,
                patch: v.patch,
                build: AppInfo.osBuild
            )
            let hasDirectSupport = v.major >= 26
                ? isCurrentDeviceSupported
                : (ExploitSupportPolicy.supportsKernelExploit(major: v.major, minor: v.minor, patch: v.patch) || KernelExploit.hasSandboxAccess())
            let statusSuffix: String = !isCurrentDeviceSupported
                ? ""
                : (hasDirectSupport ? " — Hỗ trợ trực tiếp" : " — Cần Jailbreak / TrollStore")

            HStack(spacing: 8) {
                Image(systemName: isCurrentDeviceSupported ? (hasDirectSupport ? "checkmark.circle.fill" : "exclamationmark.triangle.fill") : "xmark.octagon.fill")
                    .compatForegroundStyle(isCurrentDeviceSupported ? (hasDirectSupport ? Color.green : Color.orange) : Color.red)
                Text(language.text("onboarding.versions_footer", AppInfo.osVersion, AppInfo.osBuild) + statusSuffix)
                    .font(.caption.weight(.medium))
                    .compatForegroundStyle(isCurrentDeviceSupported ? Color.primary : Color.secondary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .compatBackground(AppTheme.elevatedBackground, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .compatOverlay {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(isCurrentDeviceSupported ? Color.green.opacity(0.3) : Color.orange.opacity(0.3), lineWidth: 1)
            }
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .top)
    }

    private var installPage: some View {
        VStack(spacing: 20) {
            featureIcon(systemName: "exclamationmark.shield.fill", color: .orange)

            VStack(spacing: 8) {
                Text(language.text("onboarding.install_title"))
                    .font(.title3.weight(.bold))
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                Text(language.text("onboarding.install_message"))
                    .font(.body)
                    .compatForegroundStyle(Color.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }

            VStack(alignment: .leading, spacing: 10) {
                installBullet(icon: "checkmark.seal.fill", text: language.text("onboarding.install_ok"), color: .green)
                installBullet(icon: "xmark.octagon.fill", text: language.text("onboarding.install_bad"), color: .red)
                installBullet(icon: "exclamationmark.triangle.fill", text: language.text("onboarding.install_jailbreak"), color: .orange)
            }
            .padding(14)
            .compatBackground(
                AppTheme.consoleBackground,
                in: RoundedRectangle(cornerRadius: 14, style: .continuous)
            )
            .compatOverlay {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(AppTheme.hairline, lineWidth: 1)
            }

            Text(language.text("onboarding.install_footer"))
                .font(.caption)
                .compatForegroundStyle(Color.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .top)
    }

    private func featureIcon(systemName: String, color: Color) -> some View {
        ZStack {
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(AppTheme.elevatedBackground)
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .stroke(color.opacity(0.38), lineWidth: 1)
                )
            Image(systemName: CompatSymbol.resolve(systemName))
                .font(.system(size: 28, weight: .medium))
                .compatForegroundStyle(color)
        }
        .frame(width: 72, height: 72)
        .accessibilityHidden(true)
    }

    private func versionRow(icon: String, title: String, value: String, color: Color) -> some View {
        CompatViewThatFits {
            HStack(spacing: 10) {
                Image(systemName: icon).compatForegroundStyle(color)
                Text(title).fontWeight(.semibold)
                Spacer()
                Text(value)
                    .font(.system(.subheadline, design: .monospaced))
                    .compatForegroundStyle(Color.secondary)
            }
        } vertical: {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 10) {
                    Image(systemName: icon)
                        .compatForegroundStyle(color)
                    Text(title)
                        .fontWeight(.semibold)
                        .compatForegroundStyle(Color.primary)
                }
                Text(value)
                    .font(.system(.subheadline, design: .monospaced))
                    .compatForegroundStyle(Color.secondary)
                    .padding(.leading, 26)
            }
        }
        .font(.subheadline)
        .padding(12)
        .compatBackground(AppTheme.elevatedBackground, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .compatOverlay {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(AppTheme.hairline, lineWidth: 1)
        }
    }

    private func installBullet(icon: String, text: String, color: Color) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .compatForegroundStyle(color)
                .font(.body.weight(.semibold))
                .frame(width: 20)
                .accessibilityHidden(true)
            Text(text)
                .font(.subheadline)
                .compatForegroundStyle(Color.primary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var controls: some View {
        VStack(spacing: 12) {
            CompatViewThatFits {
                HStack(spacing: 12) {
                    controlButtons
                }
            } vertical: {
                VStack(spacing: 10) {
                    controlButtons
                }
            }
            .frame(maxWidth: 560)
            .padding(.horizontal, 20)
        }
        .padding(.top, 12)
        .padding(.bottom, 10)
        .frame(maxWidth: .infinity)
        .compatBackground {
            CompatMaterialView(kind: .bar)
        }
        .compatOverlay(alignment: .top) {
            Divider()
        }
    }

    @ViewBuilder
    private var controlButtons: some View {
        if step != .welcome {
            Button {
                guard let previousStep = step.prev else { return }
                navigate(to: previousStep, direction: .backward)
            } label: {
                Label(language.text("common.back"), systemImage: "chevron.left")
                    .frame(maxWidth: .infinity)
            }
            .compatButtonStyle(.bordered)
            .compatControlSize(.large)
        }

        Button {
            if let nextStep = step.next {
                navigate(to: nextStep, direction: .forward)
            } else {
                onComplete()
            }
        } label: {
            HStack(spacing: 6) {
                Text(language.text(step == .install ? "common.finish" : "common.next"))
                if step != .install {
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .accessibilityHidden(true)
                }
            }
            .frame(maxWidth: .infinity)
        }
        .compatButtonStyle(.borderedProminent)
        .compatControlSize(.large)
    }

    private func navigate(to destination: OnboardingStep, direction: OnboardingNavigationDirection) {
        withAnimation(motionAnimation) {
            navigationDirection = direction
            step = destination
        }
    }
}

enum OnboardingStore {
    static let completedVersionKey = "onboarding.completedVersion"
    static let completedFingerprintKey = "onboarding.completedFingerprint"

    static var currentVersion: String {
        let v = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
        let b = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "0"
        return "\(v) (\(b))"
    }

    /// Per-install token: executable mtime changes on every overwrite even if version stays the same.
    static var bundleToken: String {
        if let exe = Bundle.main.executablePath,
           let attrs = try? FileManager.default.attributesOfItem(atPath: exe),
           let date = attrs[.modificationDate] as? Date {
            return String(Int(date.timeIntervalSince1970))
        }
        if let attrs = try? FileManager.default.attributesOfItem(atPath: Bundle.main.bundlePath),
           let date = (attrs[.creationDate] as? Date) ?? (attrs[.modificationDate] as? Date) {
            return String(Int(date.timeIntervalSince1970))
        }
        return "0"
    }

    static var currentFingerprint: String { "\(currentVersion)#\(bundleToken)" }

    static var completedVersion: String? {
        UserDefaults.standard.string(forKey: completedVersionKey)
    }

    static var completedFingerprint: String? {
        UserDefaults.standard.string(forKey: completedFingerprintKey)
    }

    static func shouldShow() -> Bool {
#if targetEnvironment(simulator)
        if ProcessInfo.processInfo.arguments.contains("--skip-onboarding") { return false }
        if ProcessInfo.processInfo.arguments.contains("--reset-onboarding") { return true }
#endif
        let fp = currentFingerprint
        if let stored = completedFingerprint, !stored.isEmpty {
            return stored != fp
        }
        // Migration: old installs only have completedVersion
        if let completed = completedVersion, !completed.isEmpty {
            if completed == currentVersion {
                // Same version, migrate silently — next overwrite will be detected via fingerprint
                UserDefaults.standard.set(fp, forKey: completedFingerprintKey)
                return false
            }
            return true
        }
        return true
    }

    static func markCompleted() {
        UserDefaults.standard.set(currentVersion, forKey: completedVersionKey)
        UserDefaults.standard.set(currentFingerprint, forKey: completedFingerprintKey)
    }
}
