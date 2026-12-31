namespace Org.BouncyCastle.Asn1.Misc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class IdeaCbcPar : Asn1Encodable {
	internal Asn1OctetString iv;

	public static IdeaCbcPar GetInstance(object o) {
		if (o is IdeaCbcPar) {
			return (IdeaCbcPar)o;
		}
		else if (o != null) {
			return new IdeaCbcPar(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public IdeaCbcPar(byte[] iv) {
		this.iv = new DerOctetString(Arrays.Clone(iv));
	}

	private IdeaCbcPar(Asn1Sequence seq) {
		if (seq.Count == 1) {
			iv = (Asn1OctetString)seq.GetObjectAt(0);
		}
		else {
			iv = null;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString IV {
		get {
			if (iv != null) {
				return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(Arrays.Clone(iv.GetOctets()));
			}
			else {
				return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(null);
			}
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// IDEA-CBCPar ::= SEQUENCE {
	///                      iv    OCTET STRING OPTIONAL -- exactly 8 octets
	///                  }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(1);
		if (iv != null) {
			v.Add(iv);
		}
		return new DerSequence(v);
	}
}
