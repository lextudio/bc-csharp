namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using FingerprintUtilities = Org.BouncyCastle.Bcpg.FingerprintUtilities;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket containing the fingerprint of the issuers signing (sub-) key.
 * This packet supersedes the {@link IssuerKeyID} subpacket.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-issuer-fingerprint">
 *     RFC9580 - Issuer Fingerprint</a>
 */
public partial class IssuerFingerprint : SignatureSubpacket {
	public IssuerFingerprint(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ISSUER_FINGERPRINT), critical, isLongLength, VerifyData(data)) {
	}

	public IssuerFingerprint(bool critical, int keyVersion, byte[] fingerprint) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ISSUER_FINGERPRINT), critical, false, Arrays.Prepend(fingerprint, (byte)keyVersion)) {
	}

	private static byte[] VerifyData(byte[] data) {
		if (data.Length < 1) {
			throw new System.ArgumentException("Data too short. Expect at least one octet of key version.");
		}
		return data;
	}

	public virtual int KeyVersion {
		get {
			return data[0] & 0xff;
		}
	}

	public virtual byte[] GetFingerprint() {
		return Arrays.CopyOfRange(data, 1, data.Length);
	}

	public virtual long GetKeyID() {
		return FingerprintUtilities.KeyIDFromFingerprint(KeyVersion, GetFingerprint());
	}

	public virtual KeyIdentifier GetKeyIdentifier() {
		return new KeyIdentifier(GetFingerprint());
	}
}
