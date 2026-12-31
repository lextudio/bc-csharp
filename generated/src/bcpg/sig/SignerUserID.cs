namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// Signature Subpacket containing the User ID of the identity as which the issuer created the signature.
/// </summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.22"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-signers-user-id"/>
public partial class SignerUserId : SignatureSubpacket {
	public SignerUserId(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.SignerUserId), critical, isLongLength, data) {
	}

	public SignerUserId(bool critical, string userID) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.SignerUserId), critical, false, Strings.ToUtf8ByteArray(userID)) {
	}

	/// <summary>
	/// Return the signer's user ID, decoded as UTF-8. A malformed sequence is decoded as U+FFFD rather than
	/// causing an exception; use <see cref="SignerUserId.RawId"/> for the exact bytes.
	/// </summary>
	public virtual string Id {
		get {
			return Strings.FromUtf8ByteArray(data, true);
		}
	}

	public virtual byte[] RawId {
		get {
			return Arrays.Clone(data);
		}
	}
}
