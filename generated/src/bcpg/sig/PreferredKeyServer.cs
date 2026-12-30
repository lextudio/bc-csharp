namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Signature Subpacket containing the URI of the users preferred key server.
 * This is a URI of a key server that the key holder prefers be used for updates.
 * Note that keys with multiple User IDs can have a preferred key server for each User ID.
 * Note also that since this is a URI, the key server can actually be a copy of the key
 * retrieved by ftp, http, finger, etc.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.18">
 *     RFC4880 - Preferred Key Server</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-key-server">
 *     RFC9580 - Preferred Key Server</a>
 */
public partial class PreferredKeyServer : SignatureSubpacket {
	public PreferredKeyServer(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PREFERRED_KEY_SERV), critical, isLongLength, data) {
	}

	public PreferredKeyServer(bool critical, string uri) : this(critical, false, Strings.ToUtf8ByteArray(uri)) {
	}

	/*
	 * Return the URI of the users preferred key server.
	 * @return key server uri
	 */
	public virtual string GetURI() {
		return Strings.FromUtf8ByteArray(data);
	}

	public virtual byte[] GetRawURI() {
		return Arrays.Clone(data);
	}
}
