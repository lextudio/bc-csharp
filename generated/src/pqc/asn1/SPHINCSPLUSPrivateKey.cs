namespace Org.BouncyCastle.Pqc.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// See https://datatracker.ietf.org/doc/draft-uni-qsckeys-sphincsplus/00/ for details
/// ASN.1 Encoding for a
/// SphincsPlus private key for fully populated:
/// </summary>
/// <remarks>
/// <code>
///   SPHINCSPLUSPrivateKey ::= SEQUENCE {
///     version          INTEGER {v2(1)}     --syntax version 2 (round 3)
///     skseed          OCTET STRING,        --n-byte private key seed
///     skprf           OCTET STRING,        --n-byte private key seed
///     PublicKey       SPHINCSPLUSPublicKey --public key
///   }
/// </code>
/// </remarks>
public partial class SphincsPlusPrivateKey : Asn1Encodable {
	private int version;

	private byte[] skseed;

	private byte[] skprf;

	private SphincsPlusPublicKey publicKey;

	public virtual int Version {
		get {
			return version;
		}
	}

	public virtual byte[] Skseed {
		get {
			return Arrays.Clone(skseed);
		}
	}

	public virtual byte[] Skprf {
		get {
			return Arrays.Clone(skprf);
		}
	}

	public virtual SphincsPlusPublicKey PublicKey {
		get {
			return publicKey;
		}
	}

	public SphincsPlusPrivateKey(int version, byte[] skseed, byte[] skprf) : this(version, skseed, skprf, null) {
	}

	public SphincsPlusPrivateKey(int version, byte[] skseed, byte[] skprf, SphincsPlusPublicKey publicKey) {
		this.version = version;
		this.skseed = skseed;
		this.skprf = skprf;
		this.publicKey = publicKey;
	}

	/// <remarks>Deprecated. use getInstance()</remarks>
	public SphincsPlusPrivateKey(Asn1Sequence seq) {
		version = DerInteger.GetInstance(seq.GetObjectAt(0)).IntValueExact;
		if (version != 0) {
			throw new System.ArgumentException("unrecognized version");
		}
		skseed = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(1)).GetOctets());
		skprf = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(2)).GetOctets());
		if (seq.Count == 4) {
			publicKey = SphincsPlusPublicKey.GetInstance(seq.GetObjectAt(3));
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(DerInteger.ValueOf(version));
		v.Add(new DerOctetString(skseed));
		v.Add(new DerOctetString(skprf));
		// todo optional publickey
		if (publicKey != null) {
			v.Add(new SphincsPlusPublicKey(publicKey.Pkseed, publicKey.Pkroot));
		}
		return new DerSequence(v);
	}

	public static SphincsPlusPrivateKey GetInstance(object o) {
		if (o is SphincsPlusPrivateKey) {
			return (SphincsPlusPrivateKey)o;
		}
		else if (o != null) {
			return new SphincsPlusPrivateKey(Asn1Sequence.GetInstance(o));
		}
		return null;
	}
}
