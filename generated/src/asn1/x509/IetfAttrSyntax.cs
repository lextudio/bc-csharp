namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>Implementation of <c>IetfAttrSyntax</c> as specified by RFC3281.</summary>
public partial class IetfAttrSyntax : Asn1Encodable {
	public const int ValueOctets = 1;

	public const int ValueOid = 2;

	public const int ValueUtf8 = 3;

	internal GeneralNames policyAuthority = null;

	internal Vector<object> values = new Vector<object>();

	internal int valueChoice = -1;

	public static IetfAttrSyntax GetInstance(object obj) {
		if (obj is IetfAttrSyntax) {
			return (IetfAttrSyntax)obj;
		}
		if (obj != null) {
			return new IetfAttrSyntax(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private IetfAttrSyntax(Asn1Sequence seq) {
		if (seq.Count < 1) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int i = 0;
		if (seq.GetObjectAt(0) is Asn1TaggedObject) {
			policyAuthority = GeneralNames.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(0), IBerTags.ContextSpecific, 0), false);
			i++;
		}
		else if (seq.Count == 2) {
			// VOMS fix
			policyAuthority = GeneralNames.GetInstance(seq.GetObjectAt(0));
			i++;
		}
		if (i >= seq.Count || !(seq.GetObjectAt(i) is Asn1Sequence)) {
			throw new System.ArgumentException("Non-IetfAttrSyntax encoding");
		}
		if (i + 1 != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + (i + 1));
		}
		seq = (Asn1Sequence)seq.GetObjectAt(i);
		for (Enumeration<object> e = seq.Objects; e.HasMoreElements(); ) {
			Asn1Object obj = (Asn1Object)e.NextElement();
			int type;
			if (obj is DerObjectIdentifier) {
				type = ValueOid;
			}
			else if (obj is Asn1utf8String) {
				type = ValueUtf8;
			}
			else if (obj is DerOctetString) {
				type = ValueOctets;
			}
			else {
				throw new System.ArgumentException("Bad value type encoding IetfAttrSyntax");
			}
			if (valueChoice < 0) {
				valueChoice = type;
			}
			if (type != valueChoice) {
				throw new System.ArgumentException("Mix of value types in IetfAttrSyntax");
			}
			values.AddElement(obj);
		}
	}

	public virtual GeneralNames PolicyAuthority {
		get {
			return policyAuthority;
		}
	}

	public virtual int ValueType {
		get {
			return valueChoice;
		}
	}

	public virtual object[] Values {
		get {
			if (this.ValueType == ValueOctets) {
				Asn1OctetString[] tmp = new Asn1OctetString[values.Size()];
				for (int i = 0; i != tmp.Length; i++) {
					tmp[i] = (Asn1OctetString)values.ElementAt(i);
				}
				return tmp;
			}
			else if (this.ValueType == ValueOid) {
				DerObjectIdentifier[] tmp = new DerObjectIdentifier[values.Size()];
				for (int i = 0; i != tmp.Length; i++) {
					tmp[i] = (DerObjectIdentifier)values.ElementAt(i);
				}
				return tmp;
			}
			else {
				Asn1utf8String[] tmp = new Asn1utf8String[values.Size()];
				for (int i = 0; i != tmp.Length; i++) {
					tmp[i] = (Asn1utf8String)values.ElementAt(i);
				}
				return tmp;
			}
		}
	}

	/// <summary>
	/// <code>
	///  IetfAttrSyntax ::= SEQUENCE {
	///    policyAuthority [0] GeneralNames OPTIONAL,
	///    values SEQUENCE OF CHOICE {
	///      octets OCTET STRING,
	///      oid OBJECT IDENTIFIER,
	///      string UTF8String
	///    }
	///  }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (policyAuthority != null) {
			v.Add(new DerTaggedObject(0, policyAuthority));
		}
		{
			Asn1EncodableVector v2 = new Asn1EncodableVector(values.Size());
			for (Enumeration<object> i = values.Elements(); i.HasMoreElements(); ) {
				v2.Add((Asn1Encodable)i.NextElement());
			}
			v.Add(new DerSequence(v2));
		}
		return new DerSequence(v);
	}
}
