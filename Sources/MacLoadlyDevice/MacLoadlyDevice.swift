import Foundation
import MacLoadlyCore

@main enum MacLoadlyDevice {
    private struct Request: Decodable {
        enum Action: String, Decodable {
            case scan, prepare, isInstalled, install, signedIPA, renewalEligible, renewalExpiration, renewalRetry
            case appleHTTP, fetchAnisette, secondFactor, grandSlam, certificateReview, developerPortal
            case validateImportedIdentity, validateImportedProfile
            case signIPA, signingStatus
        }

        let action: Action
        let identifier: String?
        let udid: String?
        let bundleID: String?
        let ipa: String?
        let record: RenewalPolicy.Record?
        let connected: [String]?
        let force: Bool?
        let previousExpiry: String?
        let expiry: String?
        let failures: Int?
        let network: AppleNetwork.Request?
        let caFile: String?
        let auditFile: String?
        let anisetteState: AnisetteClient.State?
        let verification: SecondFactor.Command?
        let grandSlam: GrandSlamAuth.Command?
        let certificates: CertificateReview.Command?
        let developer: DeveloperPortal.Command?
        let destination: String?
        let identity: SigningIdentity?
        let team: String?
        let certificateRecords: Data?
        let signing: IPASigner.Request?
    }

    private struct Response: Encodable {
        var devices: [CoreDevice]?
        var device: CoreDevice?
        var installed: Bool?
        var signed: IPAInspection.SignedInfo?
        var eligible: Bool?
        var retryAfter: String?
        var http: AppleNetwork.Reply?
        var networkFailure: AppleNetwork.Failure?
        var anisette: AnisetteClient.Result?
        var verification: SecondFactor.Result?
        var grandSlam: GrandSlamAuth.Result?
        var certificates: CertificateReview.Result?
        var developer: DeveloperPortal.Result?
        var signingAvailable: Bool?
        var error: String?
    }

    static func main() async {
        let response: Response
        do {
            let request = try JSONDecoder().decode(Request.self, from: FileHandle.standardInput.readDataToEndOfFile())
            response = try await handle(request, transport: CoreDeviceTransport())
        } catch {
            response = Response(error: error.localizedDescription)
        }
        do {
            try FileHandle.standardOutput.write(contentsOf: JSONEncoder().encode(response))
        } catch {
            exit(1)
        }
    }

    private static func handle(_ request: Request, transport: CoreDeviceTransport) async throws -> Response {
        switch request.action {
        case .scan:
            return Response(devices: await transport.scan())
        case .prepare:
            guard let identifier = request.identifier, let udid = request.udid else { throw InvalidRequest() }
            return Response(device: try transport.prepare(identifier: identifier, udid: udid))
        case .isInstalled:
            guard let identifier = request.identifier, let bundleID = request.bundleID else { throw InvalidRequest() }
            return Response(installed: try transport.isInstalled(identifier: identifier, bundleID: bundleID))
        case .install:
            guard let identifier = request.identifier, let udid = request.udid,
                  let path = request.ipa else { throw InvalidRequest() }
            try transport.install(ipa: URL(fileURLWithPath: path), identifier: identifier, udid: udid)
            return Response()
        case .signedIPA:
            guard let udid = request.udid, let path = request.ipa else { throw InvalidRequest() }
            return Response(signed: try IPAInspection.signedInfo(URL(fileURLWithPath: path), udid: udid))
        case .renewalEligible:
            guard let record = request.record, let connected = request.connected else { throw InvalidRequest() }
            return Response(eligible: try RenewalPolicy.isEligible(record, connected: connected, force: request.force ?? false))
        case .renewalExpiration:
            try RenewalPolicy.checkExpiration(old: request.previousExpiry, new: request.expiry)
            return Response()
        case .renewalRetry:
            guard let failures = request.failures else { throw InvalidRequest() }
            return Response(retryAfter: RenewalPolicy.retryAfter(failures: failures))
        case .appleHTTP:
            guard let network = request.network, let ca = request.caFile, let audit = request.auditFile else {
                throw InvalidRequest()
            }
            do {
                return Response(http: try await AppleNetwork.send(
                    network, caBundle: URL(fileURLWithPath: ca), auditFile: URL(fileURLWithPath: audit)
                ))
            } catch let failure as AppleNetwork.Failure {
                return Response(networkFailure: failure)
            }
        case .fetchAnisette:
            guard let ca = request.caFile, let audit = request.auditFile else { throw InvalidRequest() }
            let anisette = AnisetteClient(caBundle: URL(fileURLWithPath: ca), auditFile: URL(fileURLWithPath: audit))
            return Response(anisette: await anisette.fetch(cached: request.anisetteState))
        case .secondFactor:
            guard let command = request.verification, let ca = request.caFile, let audit = request.auditFile else {
                throw InvalidRequest()
            }
            let factor = SecondFactor(caBundle: URL(fileURLWithPath: ca), auditFile: URL(fileURLWithPath: audit))
            return Response(verification: await factor.run(command))
        case .grandSlam:
            guard let command = request.grandSlam, let ca = request.caFile, let audit = request.auditFile else {
                throw InvalidRequest()
            }
            let auth = GrandSlamAuth(caBundle: URL(fileURLWithPath: ca), auditFile: URL(fileURLWithPath: audit))
            return Response(grandSlam: try await auth.run(command))
        case .certificateReview:
            guard let command = request.certificates else { throw InvalidRequest() }
            return Response(certificates: try CertificateReview.review(command))
        case .developerPortal:
            guard let command = request.developer, let ca = request.caFile, let audit = request.auditFile else {
                throw InvalidRequest()
            }
            let portal = DeveloperPortal(caBundle: URL(fileURLWithPath: ca), auditFile: URL(fileURLWithPath: audit))
            return Response(developer: try await portal.run(command))
        case .validateImportedIdentity:
            guard let identity = request.identity, let team = request.team,
                  let certificates = request.certificateRecords else { throw InvalidRequest() }
            try identity.validate(team: team, certificates: certificates)
            return Response()
        case .validateImportedProfile:
            guard let identity = request.identity, let path = request.destination else { throw InvalidRequest() }
            try identity.validate(profile: URL(fileURLWithPath: path))
            return Response()
        case .signIPA:
            guard let signing = request.signing else { throw InvalidRequest() }
            try IPASigner.sign(signing)
            return Response()
        case .signingStatus:
            return Response(signingAvailable: IPASigner.available)
        }
    }

    private struct InvalidRequest: LocalizedError {
        var errorDescription: String? { "Yêu cầu gửi tới công cụ Swift thiếu dữ liệu." }
    }
}
