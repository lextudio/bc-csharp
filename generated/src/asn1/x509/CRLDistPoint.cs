namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using Strings = Org.BouncyCastle.Utilities.Strings;

public partial class CrlDistPoint : Asn1Encodable {
	internal Asn1Sequence seq = null;

	public static CrlDistPoint GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static CrlDistPoint GetInstance(object obj) {
		if (obj is CrlDistPoint) {
			return (CrlDistPoint)obj;
		}
		else if (obj != null) {
			return new CrlDistPoint(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static CrlDistPoint FromExtensions(global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		Extensions extensions_ = Extensions.GetInstance(extensions);
		return GetInstance(Extensions.GetExtensionParsedValue(extensions_, Extension.cRLDistributionPoints));
	}

	private CrlDistPoint(Asn1Sequence seq) {
		if (seq.Count < 1) {
			throw new System.ArgumentException("Minimum sequence size is 1", "seq");
		}
		this.seq = seq;
	}

	public CrlDistPoint(DistributionPoint[] points) {
		seq = new DerSequence(points);
	}

	/// <summary>Return the distribution points making up the sequence.</summary>
	/// <value>DistributionPoint[]</value>
	public virtual DistributionPoint[] DistributionPoints {
		get {
			DistributionPoint[] dp = new DistributionPoint[seq.Count];
			for (int i = 0; i != seq.Count; i++) {
				dp[i] = DistributionPoint.GetInstance(seq.GetObjectAt(i));
			}
			return dp;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// CRLDistPoint ::= SEQUENCE SIZE {1..MAX} OF DistributionPoint
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return seq;
	}

	public override string ToString() {
		StringBuilder buf = new StringBuilder();
		string sep = Strings.LineSeparator();
		buf.Append("CRLDistPoint:");
		buf.Append(sep);
		DistributionPoint[] dp = DistributionPoints;
		for (int i = 0; i != dp.Length; i++) {
			buf.Append("    ");
			buf.Append(dp[i]);
			buf.Append(sep);
		}
		return buf.ToString();
	}
}
