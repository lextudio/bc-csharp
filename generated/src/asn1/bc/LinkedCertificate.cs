namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DigestInfo = Org.BouncyCastle.Asn1.X509.DigestInfo;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using GeneralNames = Org.BouncyCastle.Asn1.X509.GeneralNames;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>Extension to tie an alternate certificate to the containing certificate.</summary>
/// <remarks>
/// <code>
///     LinkedCertificate := SEQUENCE {
///         digest        DigestInfo,                   -- digest of PQC certificate
///         certLocation  GeneralName,                  -- location of PQC certificate
///         certIssuer    [0] Name OPTIONAL,            -- issuer of PQC cert (if different from current certificate)
///         cACerts       [1] GeneralNames OPTIONAL,    -- CA certificates for PQC cert (one of more locations)
/// }
/// </code>
/// </remarks>
public partial class LinkedCertificate : Asn1Encodable {
	private readonly DigestInfo digest;

	private readonly GeneralName certLocation;

	private X500Name certIssuer;

	private GeneralNames cACerts;

	public LinkedCertificate(DigestInfo digest, GeneralName certLocation) : this(digest, certLocation, global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(null), null) {
	}

	public LinkedCertificate(DigestInfo digest, GeneralName certLocation, global::Org.BouncyCastle.Asn1.X509.X509Name certIssuer, GeneralNames cACerts) {
		X500Name certIssuer_ = X500Name.GetInstance(certIssuer);
		this.digest = digest;
		this.certLocation = certLocation;
		this.certIssuer = certIssuer_;
		this.cACerts = cACerts;
	}

	private LinkedCertificate(Asn1Sequence seq) {
		this.digest = DigestInfo.GetInstance(seq.GetObjectAt(0));
		this.certLocation = GeneralName.GetInstance(seq.GetObjectAt(1));
		if (seq.Count > 2) {
			int lastTagNo = -1;
			for (int i = 2; i != seq.Count; i++) {
				Asn1TaggedObject tagged = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i), IBerTags.ContextSpecific);
				if (tagged.TagNo <= lastTagNo) {
					throw new System.ArgumentException("tag [" + tagged.TagNo + "] repeated or out of order");
				}
				lastTagNo = tagged.TagNo;
				switch (tagged.TagNo) {
				case 0:
					certIssuer = X500Name.GetInstance(tagged, true);
					// CHOICE
					break;
				case 1:
					cACerts = GeneralNames.GetInstance(tagged, false);
					break;
				default:
					throw new System.ArgumentException("unknown tag in tagged field");
				}
			}
		}
	}

	public static LinkedCertificate GetInstance(object o) {
		if (o is LinkedCertificate) {
			return (LinkedCertificate)o;
		}
		else if (o != null) {
			return new LinkedCertificate(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DigestInfo Digest {
		get {
			return digest;
		}
	}

	public virtual GeneralName CertLocation {
		get {
			return certLocation;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name CertIssuer {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(certIssuer);
		}
	}

	public virtual GeneralNames CACerts {
		get {
			return cACerts;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(digest);
		v.Add(certLocation);
		if (certIssuer != null) {
			v.Add(new DerTaggedObject(true, 0, certIssuer));
			// CHOICE
		}
		if (cACerts != null) {
			v.Add(new DerTaggedObject(false, 1, cACerts));
		}
		return new DerSequence(v);
	}
}
