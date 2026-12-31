namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// Signature Subpacket for encoding a URI pointing to a document containing the policy under which the
/// signature was created.
/// </summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.20"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-policy-uri"/>
public partial class PolicyUri : SignatureSubpacket {
	public PolicyUri(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PolicyUrl), critical, isLongLength, data) {
	}

	public PolicyUri(bool critical, string uri) : this(critical, false, Strings.ToUtf8ByteArray(uri)) {
	}

	public virtual string URI {
		get {
			return Strings.FromUtf8ByteArray(data);
		}
	}

	public virtual byte[] RawURI {
		get {
			return Arrays.Clone(data);
		}
	}
}
