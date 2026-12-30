namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Signature Subpacket containing a regular expression limiting the scope of the signature.
 * Note: the RFC says the byte encoding is to be null terminated.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.14">
 *     RFC4880 - Regular Expression</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-regular-expression">
 *     RFC9580 - Regular Expression</a>
 */
public partial class RegularExpression : SignatureSubpacket {
	public RegularExpression(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REG_EXP), critical, isLongLength, data) {
		if (data.Length == 0 || data[data.Length - 1] != 0) {
			throw new System.ArgumentException("data in regex missing null termination");
		}
	}

	public RegularExpression(bool critical, string regex) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REG_EXP), critical, false, ToNullTerminatedUTF8ByteArray(regex)) {
	}

	public virtual string Regex {
		get {
			// last byte is null terminator
			return Strings.FromUtf8ByteArray(data, 0, data.Length - 1);
		}
	}

	public virtual byte[] GetRawRegex() {
		return Arrays.Clone(data);
	}

	private static byte[] ToNullTerminatedUTF8ByteArray(string @string) {
		byte[] utf8 = Strings.ToUtf8ByteArray(@string);
		return Arrays.Append(utf8, unchecked((byte)(0)));
	}
}
