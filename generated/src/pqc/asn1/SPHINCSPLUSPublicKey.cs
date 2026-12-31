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
/// See https://datatracker.ietf.org/doc/draft-uni-qsckeys-sphincsplus/00/ for details.
/// ASN.1 Encoding for a
/// SphincsPlus public key for fully populated:
/// </summary>
/// <remarks>
/// <code>
///   SPHINCSPPLUSPublicKey := SEQUENCE {
///     pkseed          OCTET STRING,     --n-byte public key seed
///     pkroot          OCTET STRING      --n-byte public hypertree root
///   }
/// </code>
/// </remarks>
public partial class SphincsPlusPublicKey : Asn1Encodable {
	private byte[] pkseed;

	private byte[] pkroot;

	public SphincsPlusPublicKey(byte[] pkseed, byte[] pkroot) {
		this.pkseed = pkseed;
		this.pkroot = pkroot;
	}

	/// <remarks>Deprecated. use getInstance()</remarks>
	public SphincsPlusPublicKey(Asn1Sequence seq) {
		pkseed = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(0)).GetOctets());
		pkroot = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(1)).GetOctets());
	}

	public virtual byte[] Pkseed {
		get {
			return Arrays.Clone(pkseed);
		}
	}

	public virtual byte[] Pkroot {
		get {
			return Arrays.Clone(pkroot);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(new DerOctetString(pkseed));
		v.Add(new DerOctetString(pkroot));
		return new DerSequence(v);
	}

	public static SphincsPlusPublicKey GetInstance(object o) {
		if (o is SphincsPlusPublicKey) {
			return (SphincsPlusPublicKey)o;
		}
		else if (o != null) {
			return new SphincsPlusPublicKey(Asn1Sequence.GetInstance(o));
		}
		return null;
	}
}
