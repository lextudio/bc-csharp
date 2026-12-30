namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Represents revocation key OpenPGP signature sub packet.
 * Note: This packet is deprecated. Applications MUST NOT generate such a packet.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.15">
 * RFC4880 - Revocation Key</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-revocation-key">
 * RFC9580 - Revocation Key</a>
 * @deprecated since RFC9580
 */
public partial class RevocationKey : SignatureSubpacket {
	// 1 octet of class,
	// 1 octet of public-key algorithm ID,
	// 20 octets of fingerprint
	public RevocationKey(bool isCritical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REVOCATION_KEY), isCritical, isLongLength, VerifyData(data)) {
	}

	public RevocationKey(bool isCritical, byte signatureClass, int keyAlgorithm, byte[] fingerprint) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REVOCATION_KEY), isCritical, false, CreateData(signatureClass, (byte)keyAlgorithm, fingerprint)) {
	}

	private static byte[] CreateData(byte signatureClass, byte keyAlgorithm, byte[] fingerprint) {
		byte[] data = new byte[2 + fingerprint.Length];
		data[0] = signatureClass;
		data[1] = keyAlgorithm;
		JavaSystem.Arraycopy(fingerprint, 0, data, 2, fingerprint.Length);
		return data;
	}

	// RFC 9580 5.2.3.23: the Revocation Key body is 1 octet of class, 1 octet of public-key
	// algorithm, then the fingerprint; the two fixed leading octets must be present (the
	// fingerprint length is key-version dependent and is not constrained here).
	private static byte[] VerifyData(byte[] data) {
		if (data.Length < 2) {
			throw new System.ArgumentException("Truncated revocation key subpacket");
		}
		return data;
	}

	public virtual RevocationKeyTag SignatureClass {
		get {
			return (RevocationKeyTag)(data[0]);
		}
	}

	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag Algorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(data[1] & 0xff);
		}
	}

	public virtual byte[] GetFingerprint() {
		return Arrays.CopyOfRange(data, 2, data.Length);
	}

	public virtual KeyIdentifier GetKeyIdentifier() {
		return new KeyIdentifier(GetFingerprint());
	}
}
