namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using BerTaggedObject = Org.BouncyCastle.Asn1.BerTaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>The EncryptedData object.</summary>
/// <remarks>
/// <code>
///      EncryptedData ::= SEQUENCE {
///           version Version,
///           encryptedContentInfo EncryptedContentInfo
///      }
///
///      EncryptedContentInfo ::= SEQUENCE {
///          contentType ContentType,
///          contentEncryptionAlgorithm  ContentEncryptionAlgorithmIdentifier,
///          encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL
///    }
///
///    EncryptedContent ::= OCTET STRING
/// </code>
/// </remarks>
public partial class EncryptedData : Asn1Encodable {
	internal Asn1Sequence data;

	public static EncryptedData GetInstance(object obj) {
		if (obj is EncryptedData) {
			return (EncryptedData)obj;
		}
		if (obj != null) {
			return new EncryptedData(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private EncryptedData(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		DerInteger version = DerInteger.GetInstance(seq.GetObjectAt(0));
		if (!version.HasValue(0)) {
			throw new System.ArgumentException("sequence not version 0");
		}
		this.data = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
	}

	public EncryptedData(DerObjectIdentifier contentType, AlgorithmIdentifier encryptionAlgorithm, Asn1Encodable content) {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(contentType);
		v.Add(encryptionAlgorithm.ToAsn1Object());
		v.Add(new BerTaggedObject(false, 0, content));
		data = new BerSequence(v);
	}

	public virtual DerObjectIdentifier ContentType {
		get {
			return DerObjectIdentifier.GetInstance(data.GetObjectAt(0));
		}
	}

	public virtual AlgorithmIdentifier EncryptionAlgorithm {
		get {
			return AlgorithmIdentifier.GetInstance(data.GetObjectAt(1));
		}
	}

	public virtual Asn1OctetString Content {
		get {
			if (data.Count == 3) {
				Asn1TaggedObject o = Asn1TaggedObject.GetInstance(data.GetObjectAt(2));
				return Asn1OctetString.GetInstance(o, false);
			}
			return null;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new BerSequence(DerInteger.Zero, data);
	}
}
