namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket for embedding one Signature into another.
 * This packet is used e.g. for embedding a primary-key binding signature
 * ({@link org.bouncycastle.openpgp.PGPSignature#PRIMARYKEY_BINDING}) into a subkey-binding signature
 * ({@link org.bouncycastle.openpgp.PGPSignature#SUBKEY_BINDING}) for a signing-capable subkey.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.26">
 *     RFC4880 - Embedded Signature</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-embedded-signature">
 *     RFC9580 - Embedded Signature</a>
 */
public partial class EmbeddedSignature : SignatureSubpacket {
	public EmbeddedSignature(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.EMBEDDED_SIGNATURE), critical, isLongLength, data) {
	}
}
