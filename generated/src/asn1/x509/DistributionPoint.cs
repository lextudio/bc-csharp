namespace Org.BouncyCastle.Asn1.X509;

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

/// <summary>The DistributionPoint object.</summary>
/// <remarks>
/// <code>
/// DistributionPoint ::= SEQUENCE {
///      distributionPoint [0] DistributionPointName OPTIONAL,
///      reasons           [1] ReasonFlags OPTIONAL,
///      cRLIssuer         [2] GeneralNames OPTIONAL
/// }
/// </code>
/// </remarks>
public partial class DistributionPoint : Asn1Encodable {
	internal DistributionPointName distributionPoint;

	internal ReasonFlags reasons;

	internal GeneralNames cRLIssuer;

	public static DistributionPoint GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static DistributionPoint GetInstance(object obj) {
		if (obj == null || obj is DistributionPoint) {
			return (DistributionPoint)obj;
		}
		if (obj is Asn1Sequence) {
			return new DistributionPoint((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("Invalid DistributionPoint: " + obj.GetType().GetName());
	}

	public DistributionPoint(Asn1Sequence seq) {
		int lastTagNo = -1;
		for (int i = 0; i != seq.Count; i++) {
			Asn1TaggedObject t = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i), IBerTags.ContextSpecific);
			if (t.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + t.TagNo + "] repeated or out of order");
			}
			lastTagNo = t.TagNo;
			switch (t.TagNo) {
			case 0:
				// CHOICE so explicit
				distributionPoint = DistributionPointName.GetInstance(t, true);
				break;
			case 1:
				reasons = new ReasonFlags(DerBitString.GetInstance(t, false));
				break;
			case 2:
				cRLIssuer = GeneralNames.GetInstance(t, false);
				break;
			default:
				throw new System.ArgumentException("unknown tag encountered: " + t.TagNo);
			}
		}
	}

	public DistributionPoint(DistributionPointName distributionPoint, ReasonFlags reasons, GeneralNames cRLIssuer) {
		this.distributionPoint = distributionPoint;
		this.reasons = reasons;
		this.cRLIssuer = cRLIssuer;
	}

	public virtual DistributionPointName GetDistributionPoint() {
		return distributionPoint;
	}

	public virtual ReasonFlags Reasons {
		get {
			return reasons;
		}
	}

	public virtual GeneralNames CrlIssuer {
		get {
			return cRLIssuer;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		if (distributionPoint != null) {
			//
			// as this is a CHOICE it must be explicitly tagged
			//
			v.Add(new DerTaggedObject(0, distributionPoint));
		}
		if (reasons != null) {
			v.Add(new DerTaggedObject(false, 1, reasons));
		}
		if (cRLIssuer != null) {
			v.Add(new DerTaggedObject(false, 2, cRLIssuer));
		}
		return new DerSequence(v);
	}

	public override string ToString() {
		string sep = global::Org.BouncyCastle.Utilities.Strings.LineSeparator();
		StringBuilder buf = new StringBuilder();
		buf.Append("DistributionPoint: [");
		buf.Append(sep);
		if (distributionPoint != null) {
			AppendObject(buf, sep, "distributionPoint", distributionPoint.ToString());
		}
		if (reasons != null) {
			AppendObject(buf, sep, "reasons", reasons.ToString());
		}
		if (cRLIssuer != null) {
			AppendObject(buf, sep, "cRLIssuer", cRLIssuer.ToString());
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
}
