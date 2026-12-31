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
/// EncryptedObjectStoreData ::= SEQUENCE {
///     encryptionAlgorithm AlgorithmIdentifier
///     encryptedContent OCTET STRING
/// }
/// </code>
/// </summary>
public partial class EncryptedObjectStoreData : Asn1Encodable {
	private readonly AlgorithmIdentifier encryptionAlgorithm;

	private readonly Asn1OctetString encryptedContent;

	public EncryptedObjectStoreData(AlgorithmIdentifier encryptionAlgorithm, byte[] encryptedContent) {
		this.encryptionAlgorithm = encryptionAlgorithm;
		this.encryptedContent = new DerOctetString(Arrays.Clone(encryptedContent));
	}

	private EncryptedObjectStoreData(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.encryptionAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		this.encryptedContent = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
	}

	public static EncryptedObjectStoreData GetInstance(object o) {
		if (o is EncryptedObjectStoreData) {
			return (EncryptedObjectStoreData)o;
		}
		else if (o != null) {
			return new EncryptedObjectStoreData(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual Asn1OctetString EncryptedContent {
		get {
			return encryptedContent;
		}
	}

	public virtual AlgorithmIdentifier EncryptionAlgorithm {
		get {
			return encryptionAlgorithm;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(encryptionAlgorithm, encryptedContent);
	}
}
