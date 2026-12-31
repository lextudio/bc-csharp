namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

public partial class AttCertIssuer : Asn1Encodable, IAsn1Choice {
	internal Asn1Encodable obj;

	internal Asn1Object choiceObj;

	public static AttCertIssuer GetInstance(object obj) {
		if (obj == null || obj is AttCertIssuer) {
			return (AttCertIssuer)obj;
		}
		else if (obj is V2Form) {
			return new AttCertIssuer(V2Form.GetInstance(obj));
		}
		else if (obj is GeneralNames) {
			return new AttCertIssuer((GeneralNames)obj);
		}
		else if (obj is Asn1TaggedObject) {
			return new AttCertIssuer(V2Form.GetInstance((Asn1TaggedObject)obj, false));
		}
		else if (obj is Asn1Sequence) {
			return new AttCertIssuer(GeneralNames.GetInstance(obj));
		}
		throw new System.ArgumentException("unknown object in factory: " + obj.GetType().GetName());
	}

	public static AttCertIssuer GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(obj.ExplicitBaseObject);
		// must be explicitly tagged
	}

	/// <summary>
	/// Don't use this one if you are trying to be RFC 3281 compliant.
	/// Use it for v1 attribute certificates only.
	/// </summary>
	/// <param name="names">our GeneralNames structure</param>
	public AttCertIssuer(GeneralNames names) {
		obj = names;
		choiceObj = obj.ToAsn1Object();
	}

	public AttCertIssuer(V2Form v2Form) {
		obj = v2Form;
		choiceObj = new DerTaggedObject(false, 0, obj);
	}

	public virtual Asn1Encodable Issuer {
		get {
			return obj;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///  AttCertIssuer ::= CHOICE {
	///       v1Form   GeneralNames,  -- MUST NOT be used in this
	///                               -- profile
	///       v2Form   [0] V2Form     -- v2 only
	///  }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return choiceObj;
	}
}
