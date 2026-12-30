namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Signature Subpacket containing the User ID of the identity as which the issuer created the signature.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.22">
 *     RFC4880 - Signer's User ID</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-signers-user-id">
 *     RFC9580 - Signer's User ID</a>
 */
public partial class SignerUserId : SignatureSubpacket {
	public SignerUserId(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.SIGNER_USER_ID), critical, isLongLength, data) {
	}

	public SignerUserId(bool critical, string userID) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.SIGNER_USER_ID), critical, false, Strings.ToUtf8ByteArray(userID)) {
	}

	/*
	 * Return the signer's user ID, decoded as UTF-8. A malformed sequence is decoded as U+FFFD rather than
	 * causing an exception; use {@link #getRawID()} for the exact bytes.
	 */
	public virtual string GetId() {
		return Strings.FromUtf8ByteArray(data, true);
	}

	public virtual byte[] GetRawId() {
		return Arrays.Clone(data);
	}
}
