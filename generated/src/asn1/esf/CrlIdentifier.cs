namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1UtcTime = Org.BouncyCastle.Asn1.Asn1UtcTime;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>
/// <code>
///  CrlIdentifier ::= SEQUENCE
/// {
///   crlissuer    Name,
///   crlIssuedTime  UTCTime,
///   crlNumber    INTEGER OPTIONAL
/// }
/// </code>
/// </summary>
public partial class CrlIdentifier : Asn1Encodable {
	private X500Name crlIssuer;

	private Asn1UtcTime crlIssuedTime;

	private DerInteger crlNumber;

	public static CrlIdentifier GetInstance(object obj) {
		if (obj is CrlIdentifier) {
			return (CrlIdentifier)obj;
		}
		else if (obj != null) {
			return new CrlIdentifier(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private CrlIdentifier(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException();
		}
		this.crlIssuer = X500Name.GetInstance(seq.GetObjectAt(0));
		this.crlIssuedTime = Asn1UtcTime.GetInstance(seq.GetObjectAt(1));
		if (seq.Count > 2) {
			this.crlNumber = DerInteger.GetInstance(seq.GetObjectAt(2));
		}
	}

	public CrlIdentifier(global::Org.BouncyCastle.Asn1.X509.X509Name crlIssuer, Asn1UtcTime crlIssuedTime) : this(global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(X500Name.GetInstance(crlIssuer)), crlIssuedTime, null) {
		X500Name crlIssuer_ = X500Name.GetInstance(crlIssuer);
	}

	public CrlIdentifier(global::Org.BouncyCastle.Asn1.X509.X509Name crlIssuer, Asn1UtcTime crlIssuedTime, BigInteger crlNumber) {
		X500Name crlIssuer_ = X500Name.GetInstance(crlIssuer);
		this.crlIssuer = crlIssuer_;
		this.crlIssuedTime = crlIssuedTime;
		if (null != crlNumber) {
			this.crlNumber = new DerInteger(crlNumber);
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name CrlIssuer {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(this.crlIssuer);
		}
	}

	public virtual Asn1UtcTime CrlIssuedTime {
		get {
			return this.crlIssuedTime;
		}
	}

	public virtual BigInteger CrlNumber {
		get {
			if (null == this.crlNumber) {
				return null;
			}
			return this.crlNumber.Value;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(this.crlIssuer.ToAsn1Object());
		v.Add(this.crlIssuedTime);
		if (null != this.crlNumber) {
			v.Add(this.crlNumber);
		}
		return new DerSequence(v);
	}
}
