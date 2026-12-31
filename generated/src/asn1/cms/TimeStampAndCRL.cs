namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using CertificateList = Org.BouncyCastle.Asn1.X509.CertificateList;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5544">RFC 5544</see>
/// Binding Documents with Time-Stamps; TimeStampAndCRL object.
/// </summary>
/// <remarks>
/// <code>
/// TimeStampAndCRL ::= SEQUENCE {
///     timeStamp   TimeStampToken,          -- according to RFC 3161
///     crl         CertificateList OPTIONAL -- according to RFC 5280
///  }
/// </code>
/// </remarks>
public partial class TimeStampAndCrl : Asn1Encodable {
	private ContentInfo timeStamp;

	private CertificateList crl;

	public TimeStampAndCrl(ContentInfo timeStamp) : this(timeStamp, null) {
	}

	public TimeStampAndCrl(ContentInfo timeStamp, CertificateList crl) {
		this.timeStamp = timeStamp;
		this.crl = crl;
	}

	private TimeStampAndCrl(Asn1Sequence seq) {
		this.timeStamp = ContentInfo.GetInstance(seq.GetObjectAt(0));
		if (seq.Count == 2) {
			this.crl = CertificateList.GetInstance(seq.GetObjectAt(1));
		}
	}

	/// <summary>Return a TimeStampAndCRL object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="TimeStampAndCrl"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with TimeStampAndCRL structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static TimeStampAndCrl GetInstance(object obj) {
		if (obj is TimeStampAndCrl) {
			return (TimeStampAndCrl)obj;
		}
		else if (obj != null) {
			return new TimeStampAndCrl(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual ContentInfo TimeStampToken {
		get {
			return this.timeStamp;
		}
	}

	/// <remarks>Deprecated. use getCRL()</remarks>
	public virtual CertificateList CertificateList {
		get {
			return this.crl;
		}
	}

	public virtual CertificateList Crl {
		get {
			return this.crl;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(timeStamp);
		if (crl != null) {
			v.Add(crl);
		}
		return new DerSequence(v);
	}
}
