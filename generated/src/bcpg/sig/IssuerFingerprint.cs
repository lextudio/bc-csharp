namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using FingerprintUtilities = Org.BouncyCastle.Bcpg.FingerprintUtilities;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/// <summary>
/// Signature Subpacket containing the fingerprint of the issuers signing (sub-) key.
/// This packet supersedes the <see cref="IssuerKeyId"/> subpacket.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-issuer-fingerprint"/>
public partial class IssuerFingerprint : SignatureSubpacket {
	public IssuerFingerprint(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.IssuerFingerprint), critical, isLongLength, VerifyData(data)) {
	}

	public IssuerFingerprint(bool critical, int keyVersion, byte[] fingerprint) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.IssuerFingerprint), critical, false, Arrays.Prepend(fingerprint, (byte)keyVersion)) {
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

	public virtual byte[] Fingerprint {
		get {
			return Arrays.CopyOfRange(data, 1, data.Length);
		}
	}

	public virtual long KeyID {
		get {
			return FingerprintUtilities.KeyIDFromFingerprint(KeyVersion, Fingerprint);
		}
	}

	public virtual KeyIdentifier KeyIdentifier {
		get {
			return new KeyIdentifier(Fingerprint);
		}
	}
}
