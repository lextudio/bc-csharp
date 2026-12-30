namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket encoding, which features are supported by the key-holders implementation.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.24">
 *     RFC4880 - Features</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-features">
 *     RFC9580 - Features</a>
 */
public partial class Features : SignatureSubpacket {
	/*
	 * Identifier for the Modification Detection (packets 18 and 19)
	 * Symmetrically Encrypted Integrity Protected Data packet version 1.
	 */
	public static readonly byte FEATURE_MODIFICATION_DETECTION = 0x01;

	/*
	 * Identifier for the AEAD Encrypted Data Packet (packet 20) and version 5
	 * Symmetric-Key Encrypted Session Key Packets (packet 3)
	 */
	public static readonly byte FEATURE_AEAD_ENCRYPTED_DATA = 0x02;

	/*
	 * Identifier for the Version 5 Public-Key Packet format and corresponding new
	 * fingerprint format
	 */
	public static readonly byte FEATURE_VERSION_5_PUBLIC_KEY = 0x04;

	/*
	 * Symmetrically Encrypted Integrity Protected Data packet version 2.
	 */
	public static readonly byte FEATURE_SEIPD_V2 = 0x08;

	private static byte[] FeatureToByteArray(byte feature) {
		byte[] data = new byte[1];
		data[0] = feature;
		return data;
	}

	public Features(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.FEATURES), critical, isLongLength, VerifyData(data)) {
	}

	public Features(bool critical, byte features) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.FEATURES), critical, false, FeatureToByteArray(features)) {
	}

	public Features(bool critical, int features) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.FEATURES), critical, false, FeatureToByteArray((byte)features)) {
	}

	// RFC 9580 5.2.3.32: the Features body carries the feature flags; getFeatures() and
	// supportsFeature() read the first octet (data[0]), so at least one octet is required.
	private static byte[] VerifyData(byte[] data) {
		if (data.Length < 1) {
			throw new System.ArgumentException("Truncated Features subpacket");
		}
		return data;
	}

	public virtual byte GetFeatures() {
		return data[0];
	}

	/*
	 * Returns if modification detection is supported.
	 */
	public virtual bool SupportsModificationDetection {
		get {
			return SupportsFeature(FEATURE_MODIFICATION_DETECTION);
		}
	}

	public virtual bool SupportsSeipdV2() {
		return SupportsFeature(FEATURE_SEIPD_V2);
	}

	/*
	 * Returns if a particular feature is supported.
	 */
	public virtual bool SupportsFeature(byte feature) {
		return ((sbyte)data[0] & (sbyte)feature) != 0;
	}
}
