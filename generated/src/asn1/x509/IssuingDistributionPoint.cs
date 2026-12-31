namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// <code>
/// IssuingDistributionPoint ::= SEQUENCE {
///   distributionPoint          [0] DistributionPointName OPTIONAL,
///   onlyContainsUserCerts      [1] BOOLEAN DEFAULT FALSE,
///   onlyContainsCACerts        [2] BOOLEAN DEFAULT FALSE,
///   onlySomeReasons            [3] ReasonFlags OPTIONAL,
///   indirectCRL                [4] BOOLEAN DEFAULT FALSE,
///   onlyContainsAttributeCerts [5] BOOLEAN DEFAULT FALSE }
/// </code>
/// </summary>
public partial class IssuingDistributionPoint : Asn1Encodable {
	private DistributionPointName distributionPoint;

	private bool onlyContainsUserCerts;

	private bool onlyContainsCACerts;

	private ReasonFlags onlySomeReasons;

	private bool indirectCRL;

	private bool onlyContainsAttributeCerts;

	private Asn1Sequence seq;

	public static IssuingDistributionPoint GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static IssuingDistributionPoint GetInstance(object obj) {
		if (obj is IssuingDistributionPoint) {
			return (IssuingDistributionPoint)obj;
		}
		else if (obj != null) {
			return new IssuingDistributionPoint(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>Constructor from given details.</summary>
	/// <param name="distributionPoint">May contain an URI as pointer to most current CRL.</param>
	/// <param name="onlyContainsUserCerts">Covers revocation information for end certificates.</param>
	/// <param name="onlyContainsCACerts">Covers revocation information for CA certificates.</param>
	/// <param name="onlySomeReasons">Which revocation reasons does this point cover.</param>
	/// <param name="indirectCRL">
	/// If <c>true</c> then the CRL contains revocation
	///            information about certificates issued by other CAs.
	/// </param>
	/// <param name="onlyContainsAttributeCerts">Covers revocation information for attribute certificates.</param>
	public IssuingDistributionPoint(DistributionPointName distributionPoint, bool onlyContainsUserCerts, bool onlyContainsCACerts, ReasonFlags onlySomeReasons, bool indirectCRL, bool onlyContainsAttributeCerts) {
		if ((onlyContainsCACerts && (onlyContainsUserCerts || onlyContainsAttributeCerts)) || (onlyContainsUserCerts && onlyContainsAttributeCerts)) {
			throw new System.ArgumentException("only one of onlyContainsCACerts, onlyContainsUserCerts, or onlyContainsAttributeCerts can be true");
		}
		this.distributionPoint = distributionPoint;
		this.indirectCRL = indirectCRL;
		this.onlyContainsAttributeCerts = onlyContainsAttributeCerts;
		this.onlyContainsCACerts = onlyContainsCACerts;
		this.onlyContainsUserCerts = onlyContainsUserCerts;
		this.onlySomeReasons = onlySomeReasons;
		Asn1EncodableVector vec = new Asn1EncodableVector(6);
		if (distributionPoint != null) {
			// CHOICE item so explicitly tagged
			vec.Add(new DerTaggedObject(true, 0, distributionPoint));
		}
		if (onlyContainsUserCerts) {
			vec.Add(new DerTaggedObject(false, 1, DerBoolean.GetInstance(true)));
		}
		if (onlyContainsCACerts) {
			vec.Add(new DerTaggedObject(false, 2, DerBoolean.GetInstance(true)));
		}
		if (onlySomeReasons != null) {
			vec.Add(new DerTaggedObject(false, 3, onlySomeReasons));
		}
		if (indirectCRL) {
			vec.Add(new DerTaggedObject(false, 4, DerBoolean.GetInstance(true)));
		}
		if (onlyContainsAttributeCerts) {
			vec.Add(new DerTaggedObject(false, 5, DerBoolean.GetInstance(true)));
		}
		seq = new DerSequence(vec);
	}

	/// <summary>Shorthand Constructor from given details.</summary>
	/// <param name="distributionPoint">May contain an URI as pointer to most current CRL.</param>
	/// <param name="indirectCRL">
	/// If <c>true</c> then the CRL contains revocation
	///            information about certificates issued by other CAs.
	/// </param>
	/// <param name="onlyContainsAttributeCerts">Covers revocation information for attribute certificates.</param>
	public IssuingDistributionPoint(DistributionPointName distributionPoint, bool indirectCRL, bool onlyContainsAttributeCerts) : this(distributionPoint, false, false, null, indirectCRL, onlyContainsAttributeCerts) {
	}

	/// <summary>Constructor from ASN1Sequence</summary>
	private IssuingDistributionPoint(Asn1Sequence seq) {
		this.seq = seq;
		int lastTagNo = -1;
		for (int i = 0; i != seq.Count; i++) {
			Asn1TaggedObject o = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i), IBerTags.ContextSpecific);
			if (o.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + o.TagNo + "] repeated or out of order");
			}
			lastTagNo = o.TagNo;
			switch (o.TagNo) {
			case 0:
				// CHOICE so explicit
				distributionPoint = DistributionPointName.GetInstance(o, true);
				break;
			case 1:
				onlyContainsUserCerts = DerBoolean.GetInstance(o, false).IsTrue;
				break;
			case 2:
				onlyContainsCACerts = DerBoolean.GetInstance(o, false).IsTrue;
				break;
			case 3:
				onlySomeReasons = new ReasonFlags(DerBitString.GetInstance(o, false));
				break;
			case 4:
				indirectCRL = DerBoolean.GetInstance(o, false).IsTrue;
				break;
			case 5:
				onlyContainsAttributeCerts = DerBoolean.GetInstance(o, false).IsTrue;
				break;
			default:
				throw new System.ArgumentException("unknown tag");
			}
		}
	}

	public virtual bool OnlyContainsUserCerts {
		get {
			return onlyContainsUserCerts;
		}
	}

	public virtual bool OnlyContainsCACerts {
		get {
			return onlyContainsCACerts;
		}
	}

	public virtual bool IsIndirectCrl {
		get {
			return indirectCRL;
		}
	}

	public virtual bool OnlyContainsAttributeCerts {
		get {
			return onlyContainsAttributeCerts;
		}
	}

	/// <returns>Returns the distributionPoint.</returns>
	public virtual DistributionPointName DistributionPoint {
		get {
			return distributionPoint;
		}
	}

	/// <returns>Returns the onlySomeReasons.</returns>
	public virtual ReasonFlags OnlySomeReasons {
		get {
			return onlySomeReasons;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return seq;
	}

	public override string ToString() {
		string sep = Strings.LineSeparator();
		StringBuilder buf = new StringBuilder();
		buf.Append("IssuingDistributionPoint: [");
		buf.Append(sep);
		if (distributionPoint != null) {
			AppendObject(buf, sep, "distributionPoint", distributionPoint.ToString());
		}
		if (onlyContainsUserCerts) {
			AppendObject(buf, sep, "onlyContainsUserCerts", BooleanToString(onlyContainsUserCerts));
		}
		if (onlyContainsCACerts) {
			AppendObject(buf, sep, "onlyContainsCACerts", BooleanToString(onlyContainsCACerts));
		}
		if (onlySomeReasons != null) {
			AppendObject(buf, sep, "onlySomeReasons", onlySomeReasons.ToString());
		}
		if (onlyContainsAttributeCerts) {
			AppendObject(buf, sep, "onlyContainsAttributeCerts", BooleanToString(onlyContainsAttributeCerts));
		}
		if (indirectCRL) {
			AppendObject(buf, sep, "indirectCRL", BooleanToString(indirectCRL));
		}
		buf.Append("]");
		buf.Append(sep);
		return buf.ToString();
	}

	private void AppendObject(StringBuilder buf, string sep, string name, string value) {
		string indent = "    ";
		buf.Append(indent);
		buf.Append(name);
		buf.Append(":");
		buf.Append(sep);
		buf.Append(indent);
		buf.Append(indent);
		buf.Append(value);
		buf.Append(sep);
	}

	private string BooleanToString(bool value) {
		return value ? "true" : "false";
	}
}
