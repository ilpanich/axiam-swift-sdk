import Foundation

/// A proof of a second factor the account already has (CONTRACT.md §5.2 rule 4, contract 1.77):
/// exactly one of a code of its authenticator app and the answer of a passkey or security key to
/// ``AxiamClient/webauthnStepUpStart()``. Each proof works once.
public enum SecondFactorProof: Sendable {
    /// A code of the authenticator app.
    case totp(code: Sensitive<String>)
    /// The `state_token` of ``AxiamClient/webauthnStepUpStart()`` and the authenticator's answer,
    /// as the platform's response JSON, verbatim (§24.6a).
    case webauthn(stateToken: Sensitive<String>, response: String)
}

/// The `step_up_token` and `factor_proof` members of a change of the caller's own factors or
/// links.
enum StepUpMembers {
    /// `body`, a JSON object, with the members that were given. The authenticator's answer is
    /// spliced in as it came.
    static func adding(
        stepUpToken: Sensitive<String>? = nil,
        factorProof: SecondFactorProof?,
        to body: Data,
        operation: String
    ) throws -> Data {
        var members: [(name: String, value: Data)] = []
        if let stepUpToken {
            members.append(("step_up_token", try JSONEncoder().encode(stepUpToken.wrapped)))
        }
        switch factorProof {
        case .totp(let code):
            members.append(("factor_proof", try JSONEncoder().encode(["totp_code": code.wrapped])))
        case .webauthn(let stateToken, let response):
            members.append(("factor_proof", try AxiamClient.webauthnFinishBody(
                stateToken: stateToken, response: response, operation: operation)))
        case nil:
            break
        }
        guard !members.isEmpty else { return body }

        var out = body.dropLast()
        for member in members {
            if out.count > 1 { out.append(UInt8(ascii: ",")) }
            out.append(Data("\"\(member.name)\":".utf8))
            out.append(member.value)
        }
        out.append(UInt8(ascii: "}"))
        return Data(out)
    }
}
