namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerGeneralizedTime = Org.BouncyCastle.Asn1.DerGeneralizedTime;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;

/// <summary>
/// <code>
/// ObjectData ::= SEQUENCE {
///     type             INTEGER,
///     identifier       UTF8String,
///     creationDate     GeneralizedTime,
///     lastModifiedDate GeneralizedTime,
///     data             OCTET STRING,
///     comment          UTF8String OPTIONAL
/// }
/// </code>
/// </summary>
public partial class ObjectData : Asn1Encodable {
	private readonly BigInteger type;

	private readonly string identifier;

	private readonly Asn1GeneralizedTime creationDate;

	private readonly Asn1GeneralizedTime lastModifiedDate;

	private readonly Asn1OctetString data;

	private readonly string comment;

	private ObjectData(Asn1Sequence seq) {
		this.type = DerInteger.GetInstance(seq.GetObjectAt(0)).Value;
		this.identifier = Asn1utf8String.GetInstance(seq.GetObjectAt(1)).String;
		this.creationDate = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(2));
		this.lastModifiedDate = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(3));
		this.data = Asn1OctetString.GetInstance(seq.GetObjectAt(4));
		this.comment = (seq.Count == 6) ? Asn1utf8String.GetInstance(seq.GetObjectAt(5)).String : null;
	}

	public ObjectData(BigInteger type, string identifier, Date creationDate, Date lastModifiedDate, byte[] data, string comment) {
		this.type = type;
		this.identifier = identifier;
		this.creationDate = new DerGeneralizedTime(Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(creationDate));
		this.lastModifiedDate = new DerGeneralizedTime(Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(lastModifiedDate));
		this.data = new DerOctetString(Arrays.Clone(data));
		this.comment = comment;
	}

	public static ObjectData GetInstance(object obj) {
		if (obj is ObjectData) {
			return (ObjectData)obj;
		}
		else if (obj != null) {
			return new ObjectData(Asn1Sequence.GetInstance(obj));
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

	public virtual byte[] Data {
		get {
			return Arrays.Clone(data.GetOctets());
		}
	}

	public virtual string Identifier {
		get {
			return identifier;
		}
	}

	public virtual Asn1GeneralizedTime LastModifiedDate {
		get {
			return lastModifiedDate;
		}
	}

	public virtual BigInteger GetType() {
		return type;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(6);
		v.Add(new DerInteger(type));
		v.Add(new DerUtf8String(identifier));
		v.Add(creationDate);
		v.Add(lastModifiedDate);
		v.Add(data);
		if (comment != null) {
			v.Add(new DerUtf8String(comment));
		}
		return new DerSequence(v);
	}
}
