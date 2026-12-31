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
/// ASN.1 Encoding for a
/// FALCON private key for fully populated:
/// </summary>
/// <remarks>
/// <code>
/// FALCONPrivateKey ::= SEQUENCE {
///     version     INTEGER {v2(1)}    -- syntax version 2 (round 3)
///     f           OCTET STRING,      -- short integer polynomial f
///     g           OCTET STRING,      -- short integer polynomial g
///     f           OCTET STRING,      -- short integer polynomial F
///     publicKey   [0] IMPLICIT FALCONPublicKey  OPTIONAL
///                                    -- see next section
///     }
/// </code>
/// </remarks>
public partial class FalconPrivateKey : Asn1Encodable {
	private int version;

	private byte[] f;

	private byte[] g;

	private byte[] F;

	private FalconPublicKey publicKey;

	public FalconPrivateKey(int version, byte[] f, byte[] g, byte[] f1, FalconPublicKey publicKey) {
		this.version = version;
		this.f = f;
		this.g = g;
		F = f1;
		this.publicKey = publicKey;
	}

	public FalconPrivateKey(int version, byte[] f, byte[] g, byte[] f1) : this(version, f, g, f1, null) {
	}

	private FalconPrivateKey(Asn1Sequence seq) {
		version = DerInteger.GetInstance(seq.GetObjectAt(0)).IntValueExact;
		if (version != 0) {
			throw new System.ArgumentException("unrecognized version");
		}
		f = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(1)).Octets);
		g = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(2)).Octets);
		F = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(3)).Octets);
		if (seq.Count == 5) {
			publicKey = FalconPublicKey.GetInstance(seq.GetObjectAt(4));
		}
	}

	public virtual int Version {
		get {
			return version;
		}
	}

	public virtual byte[] Getf() {
		return Arrays.Clone(f);
	}

	public virtual byte[] GetF() {
		return Arrays.Clone(F);
	}

	public virtual FalconPublicKey PublicKey {
		get {
			return publicKey;
		}
	}

	public virtual byte[] G {
		get {
			return Arrays.Clone(g);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(DerInteger.ValueOf(version));
		v.Add(new DerOctetString(f));
		v.Add(new DerOctetString(g));
		v.Add(new DerOctetString(F));
		// todo optional publickey
		if (publicKey != null) {
			v.Add(new FalconPublicKey(publicKey.H));
		}
		return new DerSequence(v);
	}

	public static FalconPrivateKey GetInstance(object o) {
		if (o is FalconPrivateKey) {
			return (FalconPrivateKey)o;
		}
		else if (o != null) {
			return new FalconPrivateKey(Asn1Sequence.GetInstance(o));
		}
		return null;
	}
}
