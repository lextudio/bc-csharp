namespace Org.BouncyCastle.Pqc.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// Classic McEliece Public Key Format.
/// See https://datatracker.ietf.org/doc/draft-uni-qsckeys/ for details.
/// </summary>
/// <remarks>
/// <code>
///     FALCONPublicKey := SEQUENCE {
///         h           OCTET STRING       -- integer polynomial h
///     }
/// </code>
/// </remarks>
public partial class FalconPublicKey : Asn1Encodable {
	private byte[] h;

	public FalconPublicKey(byte[] h) {
		this.h = h;
	}

	/// <remarks>Deprecated. use getInstance()</remarks>
	public FalconPublicKey(Asn1Sequence seq) {
		h = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(0)).Octets);
	}

	public virtual byte[] H {
		get {
			return h;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(new DerOctetString(h));
		return new DerSequence(v);
	}

	public static FalconPublicKey GetInstance(object o) {
		if (o is FalconPublicKey) {
			return (FalconPublicKey)o;
		}
		else if (o != null) {
			return new FalconPublicKey(Asn1Sequence.GetInstance(o));
		}
		return null;
	}
}
