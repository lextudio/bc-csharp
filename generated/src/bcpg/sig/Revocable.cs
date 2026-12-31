namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/// <summary>Signature Subpacket marking a signature as non-revocable.</summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.12"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-revocable"/>
public partial class Revocable : SignatureSubpacket {
	public Revocable(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.Revocable), critical, isLongLength, Utilities.CheckBooleanData(data)) {
	}

	public Revocable(bool critical, bool isRevocable) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.Revocable), critical, false, Utilities.BooleanToByteArray(isRevocable)) {
	}

	public virtual bool IsRevocable {
		get {
			return Utilities.BooleanFromByteArray(data);
		}
	}
}
