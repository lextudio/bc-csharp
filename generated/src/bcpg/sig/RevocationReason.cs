namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Signature Subpacket for encoding the reason why a key was revoked.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.23">
 *     RFC4880 - Reason for Revocation</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-reason-for-revocation">
 *     RFC9580 - Reason for Revocation</a>
 */
public partial class RevocationReason : SignatureSubpacket {
	public RevocationReason(bool isCritical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REVOCATION_REASON), isCritical, isLongLength, VerifyData(data)) {
	}

	public RevocationReason(bool isCritical, byte reason, string description) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REVOCATION_REASON), isCritical, false, CreateData(reason, description)) {
	}

	private static byte[] CreateData(byte reason, string description) {
		return Arrays.Prepend(Strings.ToUtf8ByteArray(description), reason);
	}

	// RFC 9580 5.2.3.31: the Reason for Revocation body is 1 octet of revocation code
	// followed by an optional reason string, so at least one octet is required.
	private static byte[] VerifyData(byte[] data) {
		if (data.Length < 1) {
			throw new System.ArgumentException("Truncated revocation reason subpacket");
		}
		return data;
	}

	public virtual RevocationReasonTag GetRevocationReason() {
		return (RevocationReasonTag)data[0];
	}

	public virtual string GetRevocationDescription() {
		if (data.Length == 1) {
			return "";
		}
		return Strings.FromUtf8ByteArray(data, 1, data.Length - 1);
	}
}
