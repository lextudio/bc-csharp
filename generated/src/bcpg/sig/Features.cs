namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/// <summary>
/// Signature Subpacket encoding, which features are supported by the key-holders implementation.
/// </summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.24"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-features"/>
public partial class Features : SignatureSubpacket {
	/// <summary>
	/// Identifier for the Modification Detection (packets 18 and 19)
	/// Symmetrically Encrypted Integrity Protected Data packet version 1.
	/// </summary>
	public static readonly byte FeatureModificationDetection = 0x01;

	/// <summary>
	/// Identifier for the AEAD Encrypted Data Packet (packet 20) and version 5
	/// Symmetric-Key Encrypted Session Key Packets (packet 3)
	/// </summary>
	public static readonly byte FeatureAeadEncryptedData = 0x02;

	/// <summary>
	/// Identifier for the Version 5 Public-Key Packet format and corresponding new
	/// fingerprint format
	/// </summary>
	public static readonly byte FeatureVersion5PublicKey = 0x04;

	/// <summary>Symmetrically Encrypted Integrity Protected Data packet version 2.</summary>
	public static readonly byte FeatureSeipdV2 = 0x08;

	private static byte[] FeatureToByteArray(byte feature) {
		byte[] data = new byte[1];
		data[0] = feature;
		return data;
	}

	public Features(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.Features), critical, isLongLength, VerifyData(data)) {
	}

	public Features(bool critical, byte features) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.Features), critical, false, FeatureToByteArray(features)) {
	}

	public Features(bool critical, int features) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.Features), critical, false, FeatureToByteArray((byte)features)) {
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

	/// <summary>Returns if modification detection is supported.</summary>
	public virtual bool SupportsModificationDetection {
		get {
			return SupportsFeature(FeatureModificationDetection);
		}
	}

	public virtual bool SupportsSeipdV2() {
		return SupportsFeature(FeatureSeipdV2);
	}

	/// <summary>Returns if a particular feature is supported.</summary>
	public virtual bool SupportsFeature(byte feature) {
		return ((sbyte)data[0] & (sbyte)feature) != 0;
	}
}
