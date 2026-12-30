namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket containing the fingerprint of the intended recipients primary key.
 * This packet can be used to prevent malicious forwarding/replay attacks.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-intended-recipient-fingerpr">
 *     RFC9580 - Intended Recipient Fingerprint</a>
 */
public partial class IntendedRecipientFingerprint : SignatureSubpacket {
	public IntendedRecipientFingerprint(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.INTENDED_RECIPIENT_FINGERPRINT), critical, isLongLength, VerifyData(data)) {
	}

	public IntendedRecipientFingerprint(bool critical, int keyVersion, byte[] fingerprint) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.INTENDED_RECIPIENT_FINGERPRINT), critical, false, Arrays.Prepend(fingerprint, (byte)keyVersion)) {
	}

	private static byte[] VerifyData(byte[] data) {
		if (data.Length < 1) {
			throw new System.ArgumentException("Data too short. Expect at least one octet of key version number.");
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

	public virtual KeyIdentifier GetKeyIdentifier() {
		return new KeyIdentifier(GetFingerprint());
	}
}
