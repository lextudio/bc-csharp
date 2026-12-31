namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// PKIMessage ::= SEQUENCE {
/// header           PKIHeader,
/// body             PKIBody,
/// protection   [0] PKIProtection OPTIONAL,
/// extraCerts   [1] SEQUENCE SIZE (1..MAX) OF CMPCertificate
/// OPTIONAL
/// }
/// </summary>
public partial class PkiMessage : Asn1Encodable {
	private readonly PkiHeader header;

	private readonly PkiBody body;

	private readonly DerBitString protection;

	private readonly Asn1Sequence extraCerts;

	private PkiMessage(Asn1Sequence seq) {
		if (seq.Count < 1) {
			throw new System.ArgumentException("PKIMessage missing PKIHeader structure");
		}
		Enumeration<object> en = seq.Objects;
		header = PkiHeader.GetInstance(en.NextElement());
		if (en.HasMoreElements()) {
			body = PkiBody.GetInstance(en.NextElement());
		}
		else {
			throw new System.ArgumentException("PKIMessage missing PKIBody structure");
		}
		DerBitString protection = null;
		Asn1Sequence extraCerts = null;
		// protection [0] and extraCerts [1], each optional, in that order
		int lastTagNo = -1;
		while (en.HasMoreElements()) {
			Asn1TaggedObject tObj = Asn1TaggedObject.GetInstance(en.NextElement(), IBerTags.ContextSpecific);
			if (tObj.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tObj.TagNo + "] repeated or out of order");
			}
			lastTagNo = tObj.TagNo;
			if (tObj.TagNo == 0) {
				protection = DerBitString.GetInstance(tObj, true);
				if (protection.PadBits != 0) {
					throw new System.ArgumentException("protection BIT STRING not octet aligned");
				}
			}
			else if (tObj.TagNo == 1) {
				extraCerts = Asn1Sequence.GetInstance(tObj, true);
			}
			else {
				throw new System.ArgumentException("unknown tag: " + tObj.TagNo);
			}
		}
		this.protection = protection;
		this.extraCerts = extraCerts;
	}

	/// <summary>Creates a new PKIMessage.</summary>
	/// <param name="header">message header</param>
	/// <param name="body">message body</param>
	/// <param name="protection">message protection (may be null)</param>
	/// <param name="extraCerts">extra certificates (may be null)</param>
	public PkiMessage(PkiHeader header, PkiBody body, DerBitString protection, CmpCertificate[] extraCerts) {
		this.header = header;
		this.body = body;
		this.protection = protection;
		if (extraCerts != null) {
			this.extraCerts = new DerSequence(extraCerts);
		}
		else {
			this.extraCerts = null;
		}
	}

	public PkiMessage(PkiHeader header, PkiBody body, DerBitString protection) : this(header, body, protection, null) {
	}

	public PkiMessage(PkiHeader header, PkiBody body) : this(header, body, null, null) {
	}

	public static PkiMessage GetInstance(object o) {
		if (o is PkiMessage) {
			return (PkiMessage)o;
		}
		else if (o != null) {
			return new PkiMessage(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual PkiHeader Header {
		get {
			return header;
		}
	}

	public virtual PkiBody Body {
		get {
			return body;
		}
	}

	public virtual DerBitString Protection {
		get {
			return protection;
		}
	}

	public virtual CmpCertificate[] ExtraCerts {
		get {
			if (extraCerts == null) {
				return null;
			}
			CmpCertificate[] results = new CmpCertificate[extraCerts.Count];
			for (int i = 0; i < results.Length; i++) {
				results[i] = CmpCertificate.GetInstance(extraCerts.GetObjectAt(i));
			}
			return results;
		}
	}

	/// <summary>
	/// <code>
	/// PKIMessage ::= SEQUENCE {
	///                  header           PKIHeader,
	///                  body             PKIBody,
	///                  protection   [0] PKIProtection OPTIONAL,
	///                  extraCerts   [1] SEQUENCE SIZE (1..MAX) OF CMPCertificate
	///                                                                     OPTIONAL
	/// }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(header);
		v.Add(body);
		AddOptional(v, 0, protection);
		AddOptional(v, 1, extraCerts);
		return new DerSequence(v);
	}

	private void AddOptional(Asn1EncodableVector v, int tagNo, Asn1Encodable obj) {
		if (obj != null) {
			v.Add(new DerTaggedObject(true, tagNo, obj));
		}
	}
}
