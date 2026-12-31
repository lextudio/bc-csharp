namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using AuthorityInformationAccess = Org.BouncyCastle.Asn1.X509.AuthorityInformationAccess;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

public partial class ServiceLocator : Asn1Encodable {
	private readonly X500Name issuer;

	private readonly AuthorityInformationAccess locator;

	private ServiceLocator(Asn1Sequence sequence) {
		if (sequence.Count < 1 || sequence.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + sequence.Count);
		}
		this.issuer = X500Name.GetInstance(sequence.GetObjectAt(0));
		if (sequence.Count == 2) {
			this.locator = AuthorityInformationAccess.GetInstance(sequence.GetObjectAt(1));
		}
		else {
			this.locator = null;
		}
	}

	public static ServiceLocator GetInstance(object obj) {
		if (obj is ServiceLocator) {
			return (ServiceLocator)obj;
		}
		else if (obj != null) {
			return new ServiceLocator(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name Issuer {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(issuer);
		}
	}

	public virtual AuthorityInformationAccess Locator {
		get {
			return locator;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// ServiceLocator ::= SEQUENCE {
	///     issuer    Name,
	///     locator   AuthorityInfoAccessSyntax OPTIONAL }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(issuer);
		if (locator != null) {
			v.Add(locator);
		}
		return new DerSequence(v);
	}
}
