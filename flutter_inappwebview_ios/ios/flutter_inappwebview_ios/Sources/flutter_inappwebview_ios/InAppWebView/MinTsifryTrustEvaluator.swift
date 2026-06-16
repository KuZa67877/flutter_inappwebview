import Foundation
import Security

final class MinTsifryTrustEvaluator {
    private static let trustedCertificateResourceNames = [
        "russian_trusted_root_ca",
        "russian_trusted_sub_ca"
    ]

    private static let trustedCertificateExtensions = [
        "pem",
        "cer",
        "crt",
        "der"
    ]

    private static let trustedCertificateSubdirectories: [String?] = [
        nil,
        "MinTsifryCA",
        "Resources/MinTsifryCA"
    ]

    private static let allowedHosts: Set<String> = [
        "id.tbank.ru",
        "id.tinkoff.ru",
        "pay.tbank.ru",
        "payapi.tbank.ru",
        "securepay.tinkoff.ru",
        "sso-forms-prod.t-static.ru",
        "sso-forms-prod.cdn-tinkoff.ru",
        "cdn.t-static.ru",
        "cdn.tbank.ru",
        "3ds-ds1.mirconnect.ru",
        "acs9.sbrf.ru",
        "acs12.sbrf.ru",
        "bfd.sbrf.ru",
        "v1.cdnflow.ru"
    ]

    private static let allowedHostSuffixes = [
        ".sberbank.ru"
    ]

    private static var cachedAnchorCertificates: [SecCertificate]?

    static func preloadAnchorCertificates() {
        let startTime = CFAbsoluteTimeGetCurrent()
        let count = loadAnchorCertificates()?.count ?? 0
        let elapsedMs = Int((CFAbsoluteTimeGetCurrent() - startTime) * 1000)
        NSLog("[MinTsifryTrustEvaluator] preload_anchor_certificates count=%d elapsedMs=%d", count, elapsedMs)
    }

    static func isAllowedHost(_ host: String) -> Bool {
        let normalizedHost = normalizeHost(host)
        return allowedHosts.contains(normalizedHost)
            || normalizedHost == "sberbank.ru"
            || allowedHostSuffixes.contains { normalizedHost.hasSuffix($0) }
    }

    static func makeSystemTrustCredential(_ serverTrust: SecTrust, host: String) -> URLCredential? {
        let normalizedHost = normalizeHost(host)
        guard let systemTrust = makeTrustCopy(serverTrust, host: normalizedHost) else {
            log(host: normalizedHost, result: "system_rejected_no_server_certificates", serverTrust: serverTrust, error: nil)
            return nil
        }

        SecTrustSetNetworkFetchAllowed(systemTrust, false)

        let startTime = CFAbsoluteTimeGetCurrent()
        var error: CFError?
        let isTrusted = SecTrustEvaluateWithError(systemTrust, &error)
        log(
            host: normalizedHost,
            result: isTrusted ? "system_trust" : "system_rejected",
            serverTrust: systemTrust,
            error: error,
            elapsedTime: CFAbsoluteTimeGetCurrent() - startTime
        )
        return isTrusted ? URLCredential(trust: serverTrust) : nil
    }

    static func makeCustomTrustCredential(_ serverTrust: SecTrust, host: String) -> URLCredential? {
        let normalizedHost = normalizeHost(host)

        guard isAllowedHost(normalizedHost) else {
            log(host: normalizedHost, result: "not_in_allowlist", serverTrust: serverTrust, error: nil)
            return nil
        }

        guard let anchors = loadAnchorCertificates(), !anchors.isEmpty else {
            log(host: normalizedHost, result: "custom_rejected_no_anchors", serverTrust: serverTrust, error: nil)
            return nil
        }

        let policy = SecPolicyCreateSSL(true, normalizedHost as CFString)
        SecTrustSetPolicies(serverTrust, policy)

        let setAnchorsStatus = SecTrustSetAnchorCertificates(serverTrust, anchors as CFArray)
        guard setAnchorsStatus == errSecSuccess else {
            log(host: normalizedHost, result: "custom_rejected_anchor_status_\(setAnchorsStatus)", serverTrust: serverTrust, error: nil)
            return nil
        }

        let keepSystemAnchorsStatus = SecTrustSetAnchorCertificatesOnly(serverTrust, false)
        guard keepSystemAnchorsStatus == errSecSuccess else {
            log(host: normalizedHost, result: "custom_rejected_system_anchor_status_\(keepSystemAnchorsStatus)", serverTrust: serverTrust, error: nil)
            return nil
        }

        SecTrustSetNetworkFetchAllowed(serverTrust, false)

        let startTime = CFAbsoluteTimeGetCurrent()
        var error: CFError?
        let isTrusted = SecTrustEvaluateWithError(serverTrust, &error)
        log(
            host: normalizedHost,
            result: isTrusted ? "custom_trust" : "custom_rejected",
            serverTrust: serverTrust,
            error: error,
            elapsedTime: CFAbsoluteTimeGetCurrent() - startTime
        )
        return isTrusted ? URLCredential(trust: serverTrust) : nil
    }

    private static func makeTrustCopy(_ serverTrust: SecTrust, host: String) -> SecTrust? {
        let policy = SecPolicyCreateSSL(true, host as CFString)
        let certificates = certificatesFromTrust(serverTrust)
        guard !certificates.isEmpty else {
            return nil
        }

        var trustCopy: SecTrust?
        let createTrustStatus = SecTrustCreateWithCertificates(certificates as CFArray, policy, &trustCopy)
        guard createTrustStatus == errSecSuccess else {
            return nil
        }

        return trustCopy
    }

    private static func certificatesFromTrust(_ serverTrust: SecTrust) -> [SecCertificate] {
        let certificateCount = SecTrustGetCertificateCount(serverTrust)
        guard certificateCount > 0 else {
            return []
        }

        return (0..<certificateCount).compactMap { index in
            SecTrustGetCertificateAtIndex(serverTrust, index)
        }
    }

    private static func loadAnchorCertificates() -> [SecCertificate]? {
        if let cachedAnchorCertificates = cachedAnchorCertificates {
            return cachedAnchorCertificates
        }

        let certificates = trustedCertificateResourceNames.compactMap { resourceName in
            loadCertificate(resourceName: resourceName)
        }

        cachedAnchorCertificates = certificates
        return certificates
    }

    private static func loadCertificate(resourceName: String) -> SecCertificate? {
        for bundle in candidateBundles() {
            for fileExtension in trustedCertificateExtensions {
                for subdirectory in trustedCertificateSubdirectories {
                    if let url = bundle.url(forResource: resourceName, withExtension: fileExtension, subdirectory: subdirectory),
                       let data = try? Data(contentsOf: url),
                       let certificate = makeCertificate(from: data) {
                        return certificate
                    }
                }
            }
        }

        NSLog("[MinTsifryTrustEvaluator] certificate_not_found name=%@", resourceName)
        return nil
    }

    private static func candidateBundles() -> [Bundle] {
        var bundles = [Bundle.main, Bundle(for: MinTsifryTrustEvaluator.self)]

#if SWIFT_PACKAGE
        bundles.append(Bundle.module)
#endif

        let knownBundleNames = [
            "flutter_inappwebview_ios",
            "flutter_inappwebview_ios_privacy"
        ]

        for bundleName in knownBundleNames {
            if let url = Bundle.main.url(forResource: bundleName, withExtension: "bundle"),
               let bundle = Bundle(url: url) {
                bundles.append(bundle)
            }
        }

        var seen = Set<String>()
        return bundles.filter { bundle in
            let path = bundle.bundlePath
            if seen.contains(path) {
                return false
            }
            seen.insert(path)
            return true
        }
    }

    private static func makeCertificate(from data: Data) -> SecCertificate? {
        if let pemString = String(data: data, encoding: .utf8),
           pemString.contains("-----BEGIN CERTIFICATE-----") {
            let base64 = pemString
                .components(separatedBy: .newlines)
                .filter { !$0.contains("-----BEGIN CERTIFICATE-----") && !$0.contains("-----END CERTIFICATE-----") }
                .joined()

            guard let derData = Data(base64Encoded: base64) else {
                return nil
            }

            return SecCertificateCreateWithData(nil, derData as CFData)
        }

        return SecCertificateCreateWithData(nil, data as CFData)
    }

    private static func normalizeHost(_ host: String) -> String {
        host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private static func log(host: String, result: String, serverTrust: SecTrust, error: CFError?, elapsedTime: CFTimeInterval? = nil) {
        var subject = "-"
        if let leafCertificate = SecTrustGetCertificateAtIndex(serverTrust, 0),
           let summary = SecCertificateCopySubjectSummary(leafCertificate) as String? {
            subject = summary
        }

        let errorDescription = error.map { CFErrorCopyDescription($0) as String? ?? "-" } ?? "-"
        let elapsedMs = elapsedTime.map { Int($0 * 1000) } ?? -1
        NSLog(
            "[MinTsifryTrustEvaluator] host=%@ result=%@ leafSubject=%@ elapsedMs=%d error=%@",
            host,
            result,
            subject,
            elapsedMs,
            errorDescription
        )
    }
}
