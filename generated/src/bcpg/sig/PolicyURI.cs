namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Signature Subpacket for encoding a URI pointing to a document containing the policy under which the
 * signature was created.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.20">
 *     RFC4880 - Policy URI</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-policy-uri">
 *     RFC9580 - Policy URI</a>
 */
public partial class PolicyUri : SignatureSubpacket {
	public PolicyUri(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.POLICY_URL), critical, isLongLength, data) {
	}

	public PolicyUri(bool critical, string uri) : this(critical, false, Strings.ToUtf8ByteArray(uri)) {
	}

	public virtual string GetURI() {
		return Strings.FromUtf8ByteArray(data);
	}

	public virtual byte[] GetRawURI() {
		return Arrays.Clone(data);
	}
}
