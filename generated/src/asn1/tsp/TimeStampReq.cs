namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

public partial class TimeStampReq : Asn1Encodable {
	internal DerInteger version;

	internal global::Org.BouncyCastle.Asn1.Tsp.MessageImprint messageImprint;

	internal DerObjectIdentifier tsaPolicy;

	internal DerInteger nonce;

	internal DerBoolean certReq;

	internal global::Org.BouncyCastle.Asn1.X509.Extensions extensions;

	public static TimeStampReq GetInstance(object o) {
		if (o is TimeStampReq) {
			return (TimeStampReq)o;
		}
		else if (o != null) {
			return new TimeStampReq(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private TimeStampReq(Asn1Sequence seq) {
		int nbObjects = seq.Count;
		if (nbObjects < 2) {
			throw new System.ArgumentException("sequence too short to be a TimeStampReq");
		}
		int seqStart = 0;
		// version
		version = DerInteger.GetInstance(seq.GetObjectAt(seqStart));
		seqStart++;
		// messageImprint
		messageImprint = global::Org.BouncyCastle.Asn1.Tsp.MessageImprint.GetInstance(seq.GetObjectAt(seqStart));
		seqStart++;
		// reqPolicy, nonce, certReq (DEFAULT FALSE) and extensions [0], each optional, in that order
		int pos = seqStart;
		if (pos < nbObjects && seq.GetObjectAt(pos).ToAsn1Object() is DerObjectIdentifier) {
			tsaPolicy = DerObjectIdentifier.GetInstance(seq.GetObjectAt(pos++));
		}
		if (pos < nbObjects && seq.GetObjectAt(pos).ToAsn1Object() is DerInteger) {
			nonce = DerInteger.GetInstance(seq.GetObjectAt(pos++));
		}
		if (pos < nbObjects && seq.GetObjectAt(pos).ToAsn1Object() is DerBoolean) {
			certReq = DerBoolean.GetInstance(seq.GetObjectAt(pos++));
		}
		if (pos < nbObjects) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				extensions = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(tag0, false);
			}
		}
		if (pos != nbObjects) {
			throw new System.ArgumentException("unexpected element at position " + pos);
		}
	}

	public TimeStampReq(global::Org.BouncyCastle.Asn1.Tsp.MessageImprint messageImprint, DerObjectIdentifier tsaPolicy, DerInteger nonce, DerBoolean certReq, global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		global::Org.BouncyCastle.Asn1.X509.Extensions extensions_ = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(extensions);
		// default
		version = DerInteger.One;
		this.messageImprint = messageImprint;
		this.tsaPolicy = tsaPolicy;
		this.nonce = nonce;
		this.certReq = certReq;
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

	public virtual DerObjectIdentifier ReqPolicy {
		get {
			return tsaPolicy;
		}
	}

	public virtual DerInteger Nonce {
		get {
			return nonce;
		}
	}

	public virtual DerBoolean CertReq {
		get {
			if (certReq == null) {
				return DerBoolean.False;
			}
			return certReq;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions Extensions {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(extensions);
		}
	}

	/// <summary>
	/// <code>
	/// TimeStampReq ::= SEQUENCE  {
	///  version                      INTEGER  { v1(1) },
	///  messageImprint               MessageImprint,
	///    --a hash algorithm OID and the hash value of the data to be
	///    --time-stamped
	///  reqPolicy             TSAPolicyId              OPTIONAL,
	///  nonce                 INTEGER                  OPTIONAL,
	///  certReq               BOOLEAN                  DEFAULT FALSE,
	///  extensions            [0] IMPLICIT Extensions  OPTIONAL
	/// }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(6);
		v.Add(version);
		v.Add(messageImprint);
		if (tsaPolicy != null) {
			v.Add(tsaPolicy);
		}
		if (nonce != null) {
			v.Add(nonce);
		}
		if (certReq != null && certReq.IsTrue) {
			v.Add(certReq);
		}
		if (extensions != null) {
			v.Add(new DerTaggedObject(false, 0, extensions));
		}
		return new DerSequence(v);
	}
}
