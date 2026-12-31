namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using AttributeCertificate = Org.BouncyCastle.Asn1.X509.AttributeCertificate;
using AttributeX509 = Org.BouncyCastle.Asn1.X509.AttributeX509;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

public partial class SignerAttribute : Asn1Encodable {
	private object[] values;

	public static SignerAttribute GetInstance(object o) {
		if (o is SignerAttribute) {
			return (SignerAttribute)o;
		}
		else if (o != null) {
			return new SignerAttribute(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private SignerAttribute(Asn1Sequence seq) {
		int index = 0;
		values = new object[seq.Count];
		for (Enumeration<object> e = seq.Objects; e.HasMoreElements(); ) {
			Asn1TaggedObject taggedObject = Asn1TaggedObject.GetInstance(e.NextElement());
			if (taggedObject.TagNo == 0) {
				Asn1Sequence attrs = Asn1Sequence.GetInstance(taggedObject, true);
				AttributeX509[] attributes = new AttributeX509[attrs.Count];
				for (int i = 0; i != attributes.Length; i++) {
					attributes[i] = AttributeX509.GetInstance(attrs.GetObjectAt(i));
				}
				values[index] = attributes;
			}
			else if (taggedObject.TagNo == 1) {
				values[index] = AttributeCertificate.GetInstance(Asn1Sequence.GetInstance(taggedObject, true));
			}
			else {
				throw new System.ArgumentException("illegal tag: " + taggedObject.TagNo);
			}
			index++;
		}
	}

	public SignerAttribute(AttributeX509[] claimedAttributes) {
		this.values = new object[1];
		this.values[0] = claimedAttributes;
	}

	public SignerAttribute(AttributeCertificate certifiedAttributes) {
		this.values = new object[1];
		this.values[0] = certifiedAttributes;
	}

	/// <summary>
	/// Return the sequence of choices - the array elements will either be of
	/// type Attribute[] or AttributeCertificate depending on what tag was used.
	/// </summary>
	/// <value>array of choices.</value>
	public virtual object[] Values {
		get {
			object[] rv = new object[values.Length];
			JavaSystem.Arraycopy(values, 0, rv, 0, rv.Length);
			return rv;
		}
	}

	/// <summary>
	/// <code>
	///  SignerAttribute ::= SEQUENCE OF CHOICE {
	///      claimedAttributes   [0] ClaimedAttributes,
	///      certifiedAttributes [1] CertifiedAttributes }
	///
	///  ClaimedAttributes ::= SEQUENCE OF Attribute
	///  CertifiedAttributes ::= AttributeCertificate -- as defined in RFC 3281: see clause 4.1.
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(values.Length);
		for (int i = 0; i != values.Length; i++) {
			if (values[i] is AttributeX509[]) {
				v.Add(new DerTaggedObject(0, new DerSequence((AttributeX509[])values[i])));
			}
			else {
				v.Add(new DerTaggedObject(1, (AttributeCertificate)values[i]));
			}
		}
		return new DerSequence(v);
	}
}
