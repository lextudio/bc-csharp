namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/// <summary>
/// Signature Subpacket for marking a signature as exportable or non-exportable.
/// Non-exportable signatures are not intended to be published.
/// </summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.11"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-exportable-certification"/>
public partial class Exportable : SignatureSubpacket {
	public Exportable(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.Exportable), critical, isLongLength, Utilities.CheckBooleanData(data)) {
	}

	public Exportable(bool critical, bool isExportable) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.Exportable), critical, false, Utilities.BooleanToByteArray(isExportable)) {
	}

	public virtual bool IsExportable {
		get {
			return Utilities.BooleanFromByteArray(data);
		}
	}
}
