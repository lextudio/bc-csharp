namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using CertId = Org.BouncyCastle.Asn1.Crmf.CertId;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;

/// <summary>
/// <code>
///      RevAnnContent ::= SEQUENCE {
///          status              PKIStatus,
///          certId              CertId,
///          willBeRevokedAt     GeneralizedTime,
///          badSinceDate        GeneralizedTime,
///          crlDetails          Extensions  OPTIONAL
///          -- extra CRL details (e.g., crl number, reason, location, etc.)
///      }
/// </code>
/// </summary>
public partial class RevAnnContent : Asn1Encodable {
	private readonly PkiStatusEncodable status;

	private readonly CertId certId;

	private readonly Asn1GeneralizedTime willBeRevokedAt;

	private readonly Asn1GeneralizedTime badSinceDate;

	private Extensions crlDetails;

	public RevAnnContent(PkiStatusEncodable status, CertId certId, Asn1GeneralizedTime willBeRevokedAt, Asn1GeneralizedTime badSinceDate) : this(status, certId, willBeRevokedAt, badSinceDate, global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(null)) {
	}

	public RevAnnContent(PkiStatusEncodable status, CertId certId, Asn1GeneralizedTime willBeRevokedAt, Asn1GeneralizedTime badSinceDate, global::Org.BouncyCastle.Asn1.X509.X509Extensions crlDetails) {
		Extensions crlDetails_ = Extensions.GetInstance(crlDetails);
		this.status = status;
		this.certId = certId;
		this.willBeRevokedAt = willBeRevokedAt;
		this.badSinceDate = badSinceDate;
		this.crlDetails = crlDetails_;
	}

	private RevAnnContent(Asn1Sequence seq) {
		if (seq.Count < 4) {
			throw new System.ArgumentException("expected sequence size of 4");
		}
		status = PkiStatusEncodable.GetInstance(seq.GetObjectAt(0));
		certId = CertId.GetInstance(seq.GetObjectAt(1));
		willBeRevokedAt = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(2));
		badSinceDate = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(3));
		if (seq.Count > 4) {
			crlDetails = Extensions.GetInstance(seq.GetObjectAt(4));
		}
	}

	public static RevAnnContent GetInstance(object o) {
		if (o is RevAnnContent) {
			return (RevAnnContent)o;
		}
		if (o != null) {
			return new RevAnnContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual PkiStatusEncodable Status {
		get {
			return status;
		}
	}

	public virtual CertId CertID {
		get {
			return certId;
		}
	}

	public virtual Asn1GeneralizedTime WillBeRevokedAt {
		get {
			return willBeRevokedAt;
		}
	}

	public virtual Asn1GeneralizedTime BadSinceDate {
		get {
			return badSinceDate;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions CrlDetails {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(crlDetails);
		}
	}

	/// <summary>
	/// <code>
	/// RevAnnContent ::= SEQUENCE {
	///       status              PKIStatus,
	///       certId              CertId,
	///       willBeRevokedAt     GeneralizedTime,
	///       badSinceDate        GeneralizedTime,
	///       crlDetails          Extensions  OPTIONAL
	///        -- extra CRL details (e.g., crl number, reason, location, etc.)
	/// }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(5);
		v.Add(status);
		v.Add(certId);
		v.Add(willBeRevokedAt);
		v.Add(badSinceDate);
		if (crlDetails != null) {
			v.Add(crlDetails);
		}
		return new DerSequence(v);
	}
}
