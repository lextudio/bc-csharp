namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using FingerprintUtilities = Org.BouncyCastle.Bcpg.FingerprintUtilities;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket containing the key-id of the issuers signing (sub-) key.
 * If the version of that key is greater than 4, this subpacket MUST NOT be included in the signature.
 * For these keys, consider the {@link IssuerFingerprint} subpacket instead.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.5">
 *     RFC4880 - Issuer</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-issuer-key-id">
 *     RFC9580 - Issuer Key ID</a>
 */
public partial class IssuerKeyId : SignatureSubpacket {
	protected static byte[] KeyIdToBytes(long keyId) {
		byte[] data = new byte[8];
		FingerprintUtilities.WriteKeyID(keyId, data);
		return data;
	}

	public IssuerKeyId(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ISSUER_KEY_ID), critical, isLongLength, VerifyData(data)) {
	}

	public IssuerKeyId(bool critical, long keyID) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ISSUER_KEY_ID), critical, false, KeyIdToBytes(keyID)) {
	}

	// RFC 9580 5.2.3.12: the Issuer Key ID body is an 8-octet key ID, which is what
	// FingerprintUtil.readKeyID requires of the body getKeyID() hands it.
	private static byte[] VerifyData(byte[] data) {
		if (data.Length < 8) {
			throw new System.ArgumentException("Truncated issuer key-ID subpacket");
		}
		return data;
	}

	public virtual long KeyId {
		get {
			return FingerprintUtilities.ReadKeyID(data);
		}
	}

	public virtual KeyIdentifier GetKeyIdentifier() {
		return new KeyIdentifier(KeyId);
	}
}
