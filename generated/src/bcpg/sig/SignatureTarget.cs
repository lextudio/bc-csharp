namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket containing the hash value of another signature to which this signature applies to.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.25">
 *     RFC4880 - Signature Target</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-target">
 *     RFC9580 - Signature Target</a>
 */
public partial class SignatureTarget : SignatureSubpacket {
	public SignatureTarget(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.SIGNATURE_TARGET), critical, isLongLength, VerifyData(data)) {
	}

	public SignatureTarget(bool critical, int publicKeyAlgorithm, int hashAlgorithm, byte[] hashData) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.SIGNATURE_TARGET), critical, false, Arrays.Concatenate(new byte[] { (byte)publicKeyAlgorithm, (byte)hashAlgorithm }, hashData)) {
	}

	// RFC 9580 5.2.3.33: the Signature Target body is 1 octet public-key algorithm, 1 octet
	// hash algorithm, then N octets of hash; the two leading octets must be present.
	private static byte[] VerifyData(byte[] data) {
		if (data.Length < 2) {
			throw new System.ArgumentException("Truncated signature target subpacket");
		}
		return data;
	}

	public virtual int PublicKeyAlgorithm {
		get {
			return data[0] & 0xff;
		}
	}

	public virtual int HashAlgorithm {
		get {
			return data[1] & 0xff;
		}
	}

	public virtual byte[] GetHashData() {
		return Arrays.CopyOfRange(data, 2, data.Length);
	}
}
