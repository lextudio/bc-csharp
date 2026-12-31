namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>
/// <code>
///   CertificationRequest ::= SEQUENCE {
///     certificationRequestInfo  SEQUENCE {
///       version                   INTEGER,
///       subject                   Name,
///       subjectPublicKeyInfo      SEQUENCE {
///          algorithm                 AlgorithmIdentifier,
///          subjectPublicKey          BIT STRING },
///       attributes                [0] IMPLICIT SET OF Attribute },
///    signatureAlgorithm        AlgorithmIdentifier,
///    signature                 BIT STRING
///  }
/// </code>
/// </summary>
public partial class CertificationRequest : Asn1Encodable {
	private readonly CertificationRequest.CertificationRequestInfo certificationRequestInfo;

	private readonly AlgorithmIdentifier signatureAlgorithm;

	private readonly DerBitString signature;

	public CertificationRequest(X500Name subject, AlgorithmIdentifier subjectPublicAlgorithm, DerBitString subjectPublicKey, Asn1Set attributes, AlgorithmIdentifier signatureAlgorithm, DerBitString signature) {
		this.certificationRequestInfo = new CertificationRequest.CertificationRequestInfo(subject, subjectPublicAlgorithm, subjectPublicKey, attributes);
		this.signatureAlgorithm = signatureAlgorithm;
		this.signature = signature;
	}

	private CertificationRequest(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.certificationRequestInfo = new CertificationRequest.CertificationRequestInfo(Asn1Sequence.GetInstance(seq.GetObjectAt(0)));
		this.signatureAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		this.signature = DerBitString.GetInstance(seq.GetObjectAt(2));
		if (this.signature.PadBits != 0) {
			throw new System.ArgumentException("signature BIT STRING not octet aligned");
		}
	}

	public static CertificationRequest GetInstance(object o) {
		if (o is CertificationRequest) {
			return (CertificationRequest)o;
		}
		if (o != null) {
			return new CertificationRequest(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual BigInteger Version {
		get {
			return certificationRequestInfo.GetVersion().Value;
		}
	}

	public virtual X500Name Subject {
		get {
			return certificationRequestInfo.GetSubject();
		}
	}

	public virtual Asn1Set Attributes {
		get {
			return certificationRequestInfo.GetAttributes();
		}
	}

	public virtual AlgorithmIdentifier SubjectPublicKeyAlgorithm {
		get {
			return AlgorithmIdentifier.GetInstance(certificationRequestInfo.GetSubjectPublicKeyInfo().GetObjectAt(0));
		}
	}

	public virtual DerBitString SubjectPublicKey {
		get {
			return DerBitString.GetInstance(certificationRequestInfo.GetSubjectPublicKeyInfo().GetObjectAt(1));
		}
	}

	/// <summary>
	/// If the public key is an encoded object this will return the ASN.1 primitives encoded - if the bitstring
	/// can't be decoded this routine throws an IOException.
	/// </summary>
	/// <returns>the public key as an ASN.1 primitive.</returns>
	/// <remarks>Throws <c>IOException</c> - if the bit string doesn't represent a DER encoded object.</remarks>
	public virtual Asn1Object ParsePublicKey() {
		return Asn1Object.FromByteArray(SubjectPublicKey.Octets);
	}

	public virtual AlgorithmIdentifier SignatureAlgorithm {
		get {
			return signatureAlgorithm;
		}
	}

	public virtual DerBitString Signature {
		get {
			return signature;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(certificationRequestInfo);
		v.Add(signatureAlgorithm);
		v.Add(signature);
		return new DerSequence(v);
	}

	internal partial class CertificationRequestInfo : Asn1Encodable {
		internal readonly DerInteger version;

		internal readonly X500Name subject;

		internal readonly Asn1Sequence subjectPublicKeyInfo;

		internal readonly Asn1Set attributes;

		internal CertificationRequestInfo(Asn1Sequence seq) {
			if (seq.Count != 4) {
				throw new System.ArgumentException("incorrect sequence size for CertificationRequestInfo");
			}
			version = DerInteger.GetInstance(seq.GetObjectAt(0));
			subject = X500Name.GetInstance(seq.GetObjectAt(1));
			subjectPublicKeyInfo = Asn1Sequence.GetInstance(seq.GetObjectAt(2));
			if (subjectPublicKeyInfo.Count != 2) {
				throw new System.ArgumentException("incorrect subjectPublicKeyInfo size for CertificationRequestInfo");
			}
			Asn1TaggedObject tagobj = (Asn1TaggedObject)seq.GetObjectAt(3);
			if (tagobj.TagNo != 0) {
				throw new System.ArgumentException("incorrect tag number on attributes for CertificationRequestInfo");
			}
			attributes = Asn1Set.GetInstance(tagobj, false);
		}

		internal CertificationRequestInfo(X500Name subject, AlgorithmIdentifier algorithm, DerBitString subjectPublicKey, Asn1Set attributes) {
			this.version = DerInteger.Zero;
			this.subject = subject;
			this.subjectPublicKeyInfo = new DerSequence(algorithm, subjectPublicKey);
			this.attributes = attributes;
		}

		internal DerInteger GetVersion() {
			return version;
		}

		internal X500Name GetSubject() {
			return subject;
		}

		internal Asn1Sequence GetSubjectPublicKeyInfo() {
			return subjectPublicKeyInfo;
		}

		internal Asn1Set GetAttributes() {
			return attributes;
		}

		public override Asn1Object ToAsn1Object() {
			Asn1EncodableVector v = new Asn1EncodableVector(4);
			v.Add(version);
			v.Add(subject);
			v.Add(subjectPublicKeyInfo);
			v.Add(new DerTaggedObject(false, 0, attributes));
			return new DerSequence(v);
		}
	}
}
