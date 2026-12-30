namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket for marking a signature as exportable or non-exportable.
 * Non-exportable signatures are not intended to be published.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.11">
 *     RFC4880 - Exportable Certification</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-exportable-certification">
 *     RFC9580 - Exportable Certification</a>
 */
public partial class Exportable : SignatureSubpacket {
	public Exportable(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.EXPORTABLE), critical, isLongLength, Utilities.CheckBooleanData(data)) {
	}

	public Exportable(bool critical, bool isExportable) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.EXPORTABLE), critical, false, Utilities.BooleanToByteArray(isExportable)) {
	}

	public virtual bool IsExportable() {
		return Utilities.BooleanFromByteArray(data);
	}
}
