namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket marking a signature as non-revocable.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.12">
 *     RFC4880 - Revocable</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-revocable">
 *     RFC9580 - Revocable</a>
 */
public partial class Revocable : SignatureSubpacket {
	public Revocable(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REVOCABLE), critical, isLongLength, Utilities.CheckBooleanData(data)) {
	}

	public Revocable(bool critical, bool isRevocable) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REVOCABLE), critical, false, Utilities.BooleanToByteArray(isRevocable)) {
	}

	public virtual bool IsRevocable() {
		return Utilities.BooleanFromByteArray(data);
	}
}
