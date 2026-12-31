namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DistributionPointName = Org.BouncyCastle.Asn1.X509.DistributionPointName;
using GeneralNames = Org.BouncyCastle.Asn1.X509.GeneralNames;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// GenMsg:    {id-it TBD1}, SEQUENCE SIZE (1..MAX) OF CRLStatus
/// GenRep:    {id-it TBD2}, SEQUENCE SIZE (1..MAX) OF
/// CertificateList  |  &lt; absent &gt;
/// </summary>
/// <remarks>
/// <para>
/// CRLSource ::= CHOICE {
/// dpn          [0] DistributionPointName,
/// issuer       [1] GeneralNames }
/// </para><para></para>
/// </remarks>
public partial class CrlSource : Asn1Encodable, IAsn1Choice {
	private readonly DistributionPointName dpn;

	private readonly GeneralNames issuer;

	private CrlSource(Asn1TaggedObject ato) {
		if (ato.HasContextTag(0)) {
			dpn = DistributionPointName.GetInstance(ato, true);
			issuer = null;
		}
		else if (ato.HasContextTag(1)) {
			dpn = null;
			issuer = GeneralNames.GetInstance(ato, true);
		}
		else {
			throw new System.ArgumentException("unknown tag " + Asn1Utilities.GetTagText(ato));
		}
	}

	public CrlSource(DistributionPointName dpn, GeneralNames issuer) {
		if ((dpn == null) == (issuer == null)) {
			throw new System.ArgumentException("either dpn or issuer must be set");
		}
		this.dpn = dpn;
		this.issuer = issuer;
	}

	public static CrlSource GetInstance(object o) {
		if (o is CrlSource) {
			return (CrlSource)o;
		}
		if (o != null) {
			return new CrlSource(Asn1TaggedObject.GetInstance(o));
		}
		return null;
	}

	public virtual DistributionPointName Dpn {
		get {
			return dpn;
		}
	}

	public virtual GeneralNames Issuer {
		get {
			return issuer;
		}
	}

	public override Asn1Object ToAsn1Object() {
		if (dpn != null) {
			return new DerTaggedObject(true, 0, dpn);
		}
		return new DerTaggedObject(true, 1, issuer);
	}
}
