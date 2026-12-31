namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using CertId = Org.BouncyCastle.Asn1.Crmf.CertId;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/// <summary>
/// <code>
/// OOBCertHash ::= SEQUENCE {
/// hashAlg     [0] AlgorithmIdentifier     OPTIONAL,
/// certId      [1] CertId                  OPTIONAL,
/// hashVal         BIT STRING
/// -- hashVal is calculated over the DER encoding of the
/// -- self-signed certificate with the identifier certID.
/// }
/// </code>
/// </summary>
public partial class OobCertHash : Asn1Encodable {
	private readonly AlgorithmIdentifier hashAlg;

	private readonly CertId certId;

	private readonly DerBitString hashVal;

	private OobCertHash(Asn1Sequence seq) {
		int count = seq.Count;
		int pos = 0;
		// hashAlg [0] and certId [1], each optional, then hashVal
		AlgorithmIdentifier hashAlg = null;
		if (pos < count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				hashAlg = AlgorithmIdentifier.GetInstance(tag0, true);
			}
		}
		CertId certId = null;
		if (pos < count) {
			Asn1TaggedObject tag1 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 1);
			if (tag1 != null) {
				pos++;
				certId = CertId.GetInstance(tag1, true);
			}
		}
		if (pos != count - 1) {
			throw new System.ArgumentException("unexpected element at position " + pos);
		}
		this.hashVal = DerBitString.GetInstance(seq.GetObjectAt(pos));
		this.hashAlg = hashAlg;
		this.certId = certId;
	}

	public OobCertHash(AlgorithmIdentifier hashAlg, CertId certId, byte[] hashVal) : this(hashAlg, certId, new DerBitString(hashVal)) {
	}

	public OobCertHash(AlgorithmIdentifier hashAlg, CertId certId, DerBitString hashVal) {
		this.hashAlg = hashAlg;
		this.certId = certId;
		this.hashVal = hashVal;
	}

	public static OobCertHash GetInstance(object o) {
		if (o is OobCertHash) {
			return (OobCertHash)o;
		}
		if (o != null) {
			return new OobCertHash(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier HashAlg {
		get {
			return hashAlg;
		}
	}

	public virtual CertId CertID {
		get {
			return certId;
		}
	}

	public virtual DerBitString HashVal {
		get {
			return hashVal;
		}
	}

	/// <summary>
	/// <code>
	/// OOBCertHash ::= SEQUENCE {
	///                      hashAlg     [0] AlgorithmIdentifier     OPTIONAL,
	///                      certId      [1] CertId                  OPTIONAL,
	///                      hashVal         BIT STRING
	///                      -- hashVal is calculated over the DER encoding of the
	///                      -- self-signed certificate with the identifier certID.
	///       }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		AddOptional(v, 0, hashAlg);
		AddOptional(v, 1, certId);
		v.Add(hashVal);
		return new DerSequence(v);
	}

	private void AddOptional(Asn1EncodableVector v, int tagNo, Asn1Encodable obj) {
		if (obj != null) {
			v.Add(new DerTaggedObject(true, tagNo, obj));
		}
	}
}
