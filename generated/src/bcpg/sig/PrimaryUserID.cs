namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/// <summary>Signature Subpacket marking a User ID as primary.</summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.19"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-primary-user-id"/>
public partial class PrimaryUserId : SignatureSubpacket {
	public PrimaryUserId(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PrimaryUserId), critical, isLongLength, Utilities.CheckBooleanData(data)) {
	}

	public PrimaryUserId(bool critical, bool isPrimaryUserID) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PrimaryUserId), critical, false, Utilities.BooleanToByteArray(isPrimaryUserID)) {
	}

	public virtual bool IsPrimaryUserId {
		get {
			return Utilities.BooleanFromByteArray(data);
		}
	}
}
