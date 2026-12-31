namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;

public partial class TstInfo : Asn1Encodable {
	private DerInteger version;

	private DerObjectIdentifier tsaPolicyId;

	private global::Org.BouncyCastle.Asn1.Tsp.MessageImprint messageImprint;

	private DerInteger serialNumber;

	private Asn1GeneralizedTime genTime;

	private global::Org.BouncyCastle.Asn1.Tsp.Accuracy accuracy;

	private DerBoolean ordering;

	private DerInteger nonce;

	private GeneralName tsa;

	private global::Org.BouncyCastle.Asn1.X509.Extensions extensions;

	public static TstInfo GetInstance(object o) {
		if (o is TstInfo) {
			return (TstInfo)o;
		}
		else if (o != null) {
			return new TstInfo(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private TstInfo(Asn1Sequence seq) {
		// RFC 3161 sec. 2.4.2: five mandatory fields, then accuracy, ordering, nonce, tsa and extensions
		int count = seq.Count;
		if (count < 5 || count > 10) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		Enumeration<object> e = seq.Objects;
		// version
		version = DerInteger.GetInstance(e.NextElement());
		// tsaPolicy
		tsaPolicyId = DerObjectIdentifier.GetInstance(e.NextElement());
		// messageImprint
		messageImprint = global::Org.BouncyCastle.Asn1.Tsp.MessageImprint.GetInstance(e.NextElement());
		// serialNumber
		serialNumber = DerInteger.GetInstance(e.NextElement());
		// genTime
		genTime = Asn1GeneralizedTime.GetInstance(e.NextElement());
		// default for ordering
		ordering = DerBoolean.GetInstance(false);
		// accuracy, ordering (DEFAULT FALSE), nonce, tsa [0] and extensions [1], each optional, in that order
		int pos = 5;
		if (pos < count && seq.GetObjectAt(pos).ToAsn1Object() is Asn1Sequence) {
			accuracy = global::Org.BouncyCastle.Asn1.Tsp.Accuracy.GetInstance(seq.GetObjectAt(pos++));
		}
		if (pos < count && seq.GetObjectAt(pos).ToAsn1Object() is DerBoolean) {
			ordering = DerBoolean.GetInstance(seq.GetObjectAt(pos++));
		}
		if (pos < count && seq.GetObjectAt(pos).ToAsn1Object() is DerInteger) {
			nonce = DerInteger.GetInstance(seq.GetObjectAt(pos++));
		}
		if (pos < count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				tsa = GeneralName.GetInstance(tag0, true);
			}
		}
		if (pos < count) {
			Asn1TaggedObject tag1 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 1);
			if (tag1 != null) {
				pos++;
				extensions = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(tag1, false);
			}
		}
		if (pos != count) {
			throw new System.ArgumentException("unexpected element at position " + pos);
		}
	}

	public TstInfo(DerObjectIdentifier tsaPolicyId, global::Org.BouncyCastle.Asn1.Tsp.MessageImprint messageImprint, DerInteger serialNumber, Asn1GeneralizedTime genTime, global::Org.BouncyCastle.Asn1.Tsp.Accuracy accuracy, DerBoolean ordering, DerInteger nonce, GeneralName tsa, global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		global::Org.BouncyCastle.Asn1.X509.Extensions extensions_ = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(extensions);
		version = DerInteger.One;
		this.tsaPolicyId = tsaPolicyId;
		this.messageImprint = messageImprint;
		this.serialNumber = serialNumber;
		this.genTime = genTime;
		this.accuracy = accuracy;
		this.ordering = ordering;
		this.nonce = nonce;
		this.tsa = tsa;
		this.extensions = extensions_;
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Tsp.MessageImprint MessageImprint {
		get {
			return messageImprint;
		}
	}

	public virtual DerObjectIdentifier Policy {
		get {
			return tsaPolicyId;
		}
	}

	public virtual DerInteger SerialNumber {
		get {
			return serialNumber;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Tsp.Accuracy Accuracy {
		get {
			return accuracy;
		}
	}

	public virtual Asn1GeneralizedTime GenTime {
		get {
			return genTime;
		}
	}

	public virtual DerBoolean Ordering {
		get {
			return ordering;
		}
	}

	public virtual DerInteger Nonce {
		get {
			return nonce;
		}
	}

	public virtual GeneralName Tsa {
		get {
			return tsa;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions Extensions {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(extensions);
		}
	}

	/// <summary>
	/// <code>
	///     TSTInfo ::= SEQUENCE  {
	///        version                      INTEGER  { v1(1) },
	///        policy                       TSAPolicyId,
	///        messageImprint               MessageImprint,
	///          -- MUST have the same value as the similar field in
	///          -- TimeStampReq
	///        serialNumber                 INTEGER,
	///         -- Time-Stamping users MUST be ready to accommodate integers
	///         -- up to 160 bits.
	///        genTime                      GeneralizedTime,
	///        accuracy                     Accuracy                 OPTIONAL,
	///        ordering                     BOOLEAN             DEFAULT FALSE,
	///        nonce                        INTEGER                  OPTIONAL,
	///          -- MUST be present if the similar field was present
	///          -- in TimeStampReq.  In that case it MUST have the same value.
	///        tsa                          [0] GeneralName          OPTIONAL,
	///        extensions                   [1] IMPLICIT Extensions   OPTIONAL  }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector seq = new Asn1EncodableVector(10);
		seq.Add(version);
		seq.Add(tsaPolicyId);
		seq.Add(messageImprint);
		seq.Add(serialNumber);
		seq.Add(genTime);
		if (accuracy != null) {
			seq.Add(accuracy);
		}
		if (ordering != null && ordering.IsTrue) {
			seq.Add(ordering);
		}
		if (nonce != null) {
			seq.Add(nonce);
		}
		if (tsa != null) {
			seq.Add(new DerTaggedObject(true, 0, tsa));
		}
		if (extensions != null) {
			seq.Add(new DerTaggedObject(false, 1, extensions));
		}
		return new DerSequence(seq);
	}
}
