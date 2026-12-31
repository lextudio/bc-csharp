namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/// <summary>
/// Signature Subpacket for embedding one Signature into another.
/// This packet is used e.g. for embedding a primary-key binding signature
/// (<see cref="PgpSignature.PrimaryKeyBinding"/>) into a subkey-binding signature
/// (<see cref="PgpSignature.SubkeyBinding"/>) for a signing-capable subkey.
/// </summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.26"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-embedded-signature"/>
public partial class EmbeddedSignature : SignatureSubpacket {
	public EmbeddedSignature(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.EmbeddedSignature), critical, isLongLength, data) {
	}
}
