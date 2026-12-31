namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

public partial class ResponderID : Asn1Encodable, IAsn1Choice {
	private Asn1Encodable value;

	public ResponderID(Asn1OctetString value) {
		this.value = value;
	}

	public ResponderID(global::Org.BouncyCastle.Asn1.X509.X509Name value) {
		X500Name value_ = X500Name.GetInstance(value);
		this.value = value_;
	}

	public static ResponderID GetInstance(object obj) {
		if (obj is ResponderID) {
			return (ResponderID)obj;
		}
		else if (obj is DerOctetString) {
			return new ResponderID((DerOctetString)obj);
		}
		else if (obj is Asn1TaggedObject) {
			Asn1TaggedObject o = (Asn1TaggedObject)obj;
			if (o.TagNo == 1) {
				return new ResponderID(global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(X500Name.GetInstance(o, true)));
			}
			else {
				return new ResponderID(Asn1OctetString.GetInstance(o, true));
			}
		}
		return new ResponderID(global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(X500Name.GetInstance(obj)));
	}

	public static ResponderID GetInstance(Asn1TaggedObject obj, bool @explicit) {
		if (!@explicit) {
			throw new System.ArgumentException("choice item must be explicitly tagged");
		}
		return GetInstance(obj.ExplicitBaseObject);
	}

	public virtual byte[] KeyHash {
		get {
			if (this.value is Asn1OctetString) {
				Asn1OctetString octetString = (Asn1OctetString)this.value;
				return octetString.GetOctets();
			}
			return null;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name Name {
		get {
			if (this.value is Asn1OctetString) {
				return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(null);
			}
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(X500Name.GetInstance(value));
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// ResponderID ::= CHOICE {
	///      byName          [1] Name,
	///      byKey           [2] KeyHash }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		if (value is Asn1OctetString) {
			return new DerTaggedObject(true, 2, value);
		}
		return new DerTaggedObject(true, 1, value);
	}
}
