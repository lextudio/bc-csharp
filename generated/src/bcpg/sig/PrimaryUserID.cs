namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket marking a User ID as primary.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.19">
 *     RFC4880 - Primary User ID</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-primary-user-id">
 *     RFC9580 - Primary User ID</a>
 */
public partial class PrimaryUserId : SignatureSubpacket {
	public PrimaryUserId(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PRIMARY_USER_ID), critical, isLongLength, Utilities.CheckBooleanData(data)) {
	}

	public PrimaryUserId(bool critical, bool isPrimaryUserID) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PRIMARY_USER_ID), critical, false, Utilities.BooleanToByteArray(isPrimaryUserID)) {
	}

	public virtual bool IsPrimaryUserId() {
		return Utilities.BooleanFromByteArray(data);
	}
}
