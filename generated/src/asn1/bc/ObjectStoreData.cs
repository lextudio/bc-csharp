namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerGeneralizedTime = Org.BouncyCastle.Asn1.DerGeneralizedTime;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;

/// <summary>
/// <code>
/// ObjectStoreData ::= SEQUENCE {
///     version INTEGER.
///     dataSalt OCTET STRING,
///     integrityAlgorithm AlgorithmIdentifier,
///     creationDate GeneralizedTime,
///     lastModifiedDate GeneralizedTime,
///     objectDataSequence ObjectDataSequence,
///     comment UTF8String OPTIONAL
/// }
/// </code>
/// </summary>
public partial class ObjectStoreData : Asn1Encodable {
	private readonly BigInteger version;

	private readonly AlgorithmIdentifier integrityAlgorithm;

	private readonly Asn1GeneralizedTime creationDate;

	private readonly Asn1GeneralizedTime lastModifiedDate;

	private readonly ObjectDataSequence objectDataSequence;

	private readonly string comment;

	public ObjectStoreData(AlgorithmIdentifier integrityAlgorithm, Date creationDate, Date lastModifiedDate, ObjectDataSequence objectDataSequence, string comment) {
		this.version = BigInteger.ValueOf(1);
		this.integrityAlgorithm = integrityAlgorithm;
		this.creationDate = new DerGeneralizedTime(Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(creationDate));
		this.lastModifiedDate = new DerGeneralizedTime(Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(lastModifiedDate));
		this.objectDataSequence = objectDataSequence;
		this.comment = comment;
	}

	private ObjectStoreData(Asn1Sequence seq) {
		this.version = DerInteger.GetInstance(seq.GetObjectAt(0)).Value;
		this.integrityAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		this.creationDate = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(2));
		this.lastModifiedDate = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(3));
		this.objectDataSequence = ObjectDataSequence.GetInstance(seq.GetObjectAt(4));
		this.comment = (seq.Count == 6) ? Asn1utf8String.GetInstance(seq.GetObjectAt(5)).String : null;
	}

	public static ObjectStoreData GetInstance(object o) {
		if (o is ObjectStoreData) {
			return (ObjectStoreData)o;
		}
		else if (o != null) {
			return new ObjectStoreData(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual string Comment {
		get {
			return comment;
		}
	}

	public virtual Asn1GeneralizedTime CreationDate {
		get {
			return creationDate;
		}
	}

	public virtual AlgorithmIdentifier IntegrityAlgorithm {
		get {
			return integrityAlgorithm;
		}
	}

	public virtual Asn1GeneralizedTime LastModifiedDate {
		get {
			return lastModifiedDate;
		}
	}

	public virtual ObjectDataSequence ObjectDataSequence {
		get {
			return objectDataSequence;
		}
	}

	public virtual BigInteger Version {
		get {
			return version;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(6);
		v.Add(new DerInteger(version));
		v.Add(integrityAlgorithm);
		v.Add(creationDate);
		v.Add(lastModifiedDate);
		v.Add(objectDataSequence);
		if (comment != null) {
			v.Add(new DerUtf8String(comment));
		}
		return new DerSequence(v);
	}
}
