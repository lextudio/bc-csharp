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
/// Expires 13 May 2022
///    SABERPublicKey := SEQUENCE {
///        seed_A      OCTET STRING,        -- 32-byte seed
///        b           OCTET STRING         -- short integer polynomial b
///    }
/// </summary>
public partial class SaberPublicKey : Asn1Encodable {
	private byte[] seed_A;

	private byte[] b;

	public SaberPublicKey(byte[] seed_A, byte[] b) {
		this.seed_A = seed_A;
		this.b = b;
	}

	private SaberPublicKey(Asn1Sequence seq) {
		seed_A = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(0)).GetOctets());
		b = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(1)).GetOctets());
	}

	public virtual byte[] Seed_A {
		get {
			return seed_A;
		}
	}

	public virtual byte[] B {
		get {
			return b;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(new DerOctetString(seed_A));
		v.Add(new DerOctetString(b));
		return new DerSequence(v);
	}

	public static SaberPublicKey GetInstance(object o) {
		if (o is SaberPublicKey) {
			return (SaberPublicKey)o;
		}
		else if (o != null) {
			return new SaberPublicKey(Asn1Sequence.GetInstance(o));
		}
		return null;
	}
}
