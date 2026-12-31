namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///     EncryptedSecretKeyData ::= SEQUENCE {
///         keyEncryptionAlgorithm AlgorithmIdentifier,
///         encryptedKeyData OCTET STRING
///     }
/// </code>
/// </summary>
public partial class EncryptedSecretKeyData : Asn1Encodable {
	private readonly AlgorithmIdentifier keyEncryptionAlgorithm;

	private readonly Asn1OctetString encryptedKeyData;

	public EncryptedSecretKeyData(AlgorithmIdentifier keyEncryptionAlgorithm, byte[] encryptedKeyData) {
		this.keyEncryptionAlgorithm = keyEncryptionAlgorithm;
		this.encryptedKeyData = new DerOctetString(Arrays.Clone(encryptedKeyData));
	}

	private EncryptedSecretKeyData(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.keyEncryptionAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		this.encryptedKeyData = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
	}

	public static EncryptedSecretKeyData GetInstance(object o) {
		if (o is EncryptedSecretKeyData) {
			return (EncryptedSecretKeyData)o;
		}
		else if (o != null) {
			return new EncryptedSecretKeyData(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier KeyEncryptionAlgorithm {
		get {
			return keyEncryptionAlgorithm;
		}
	}

	public virtual byte[] EncryptedKeyData {
		get {
			return Arrays.Clone(encryptedKeyData.GetOctets());
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(keyEncryptionAlgorithm, encryptedKeyData);
	}
}
