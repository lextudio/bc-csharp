namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <remarks>Deprecated. use RSAPrivateKey</remarks>
public partial class RsaPrivateKeyStructure : Asn1Encodable {
	private int version;

	private BigInteger modulus;

	private BigInteger publicExponent;

	private BigInteger privateExponent;

	private BigInteger prime1;

	private BigInteger prime2;

	private BigInteger exponent1;

	private BigInteger exponent2;

	private BigInteger coefficient;

	private Asn1Sequence otherPrimeInfos = null;

	public static RsaPrivateKeyStructure GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static RsaPrivateKeyStructure GetInstance(object obj) {
		if (obj is RsaPrivateKeyStructure) {
			return (RsaPrivateKeyStructure)obj;
		}
		return obj == null ? null : new RsaPrivateKeyStructure(Asn1Sequence.GetInstance(obj));
	}

	public RsaPrivateKeyStructure(BigInteger modulus, BigInteger publicExponent, BigInteger privateExponent, BigInteger prime1, BigInteger prime2, BigInteger exponent1, BigInteger exponent2, BigInteger coefficient) {
		this.version = 0;
		this.modulus = modulus;
		this.publicExponent = publicExponent;
		this.privateExponent = privateExponent;
		this.prime1 = prime1;
		this.prime2 = prime2;
		this.exponent1 = exponent1;
		this.exponent2 = exponent2;
		this.coefficient = coefficient;
	}

	public RsaPrivateKeyStructure(Asn1Sequence seq) {
		if (seq.Count < 9 || seq.Count > 10) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		DerInteger v = DerInteger.GetInstance(seq.GetObjectAt(0));
		int versionValue = v.IntValueExact;
		if (versionValue < 0 || versionValue > 1) {
			throw new System.ArgumentException("wrong version for RSA private key");
		}
		version = versionValue;
		modulus = DerInteger.GetInstance(seq.GetObjectAt(1)).Value;
		publicExponent = DerInteger.GetInstance(seq.GetObjectAt(2)).Value;
		privateExponent = DerInteger.GetInstance(seq.GetObjectAt(3)).Value;
		prime1 = DerInteger.GetInstance(seq.GetObjectAt(4)).Value;
		prime2 = DerInteger.GetInstance(seq.GetObjectAt(5)).Value;
		exponent1 = DerInteger.GetInstance(seq.GetObjectAt(6)).Value;
		exponent2 = DerInteger.GetInstance(seq.GetObjectAt(7)).Value;
		coefficient = DerInteger.GetInstance(seq.GetObjectAt(8)).Value;
		if (seq.Count > 9) {
			otherPrimeInfos = Asn1Sequence.GetInstance(seq.GetObjectAt(9));
		}
	}

	public virtual int Version {
		get {
			return version;
		}
	}

	public virtual BigInteger Modulus {
		get {
			return modulus;
		}
	}

	public virtual BigInteger PublicExponent {
		get {
			return publicExponent;
		}
	}

	public virtual BigInteger PrivateExponent {
		get {
			return privateExponent;
		}
	}

	public virtual BigInteger Prime1 {
		get {
			return prime1;
		}
	}

	public virtual BigInteger Prime2 {
		get {
			return prime2;
		}
	}

	public virtual BigInteger Exponent1 {
		get {
			return exponent1;
		}
	}

	public virtual BigInteger Exponent2 {
		get {
			return exponent2;
		}
	}

	public virtual BigInteger Coefficient {
		get {
			return coefficient;
		}
	}

	/// <summary>This outputs the key in PKCS1v2 format.</summary>
	/// <remarks>
	/// <code>
	///      RSAPrivateKey ::= SEQUENCE {
	///                          version Version,
	///                          modulus INTEGER, -- n
	///                          publicExponent INTEGER, -- e
	///                          privateExponent INTEGER, -- d
	///                          prime1 INTEGER, -- p
	///                          prime2 INTEGER, -- q
	///                          exponent1 INTEGER, -- d mod (p-1)
	///                          exponent2 INTEGER, -- d mod (q-1)
	///                          coefficient INTEGER, -- (inverse of q) mod p
	///                          otherPrimeInfos OtherPrimeInfos OPTIONAL
	///                      }
	///
	///      Version ::= INTEGER { two-prime(0), multi(1) }
	///        (CONSTRAINED BY {-- version must be multi if otherPrimeInfos present --})
	/// </code>
	/// <para>
	/// This routine is written to output PKCS1 version 2.1, private keys.</para>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(10);
		v.Add(DerInteger.ValueOf(version));
		// version
		v.Add(new DerInteger(Modulus));
		v.Add(new DerInteger(PublicExponent));
		v.Add(new DerInteger(PrivateExponent));
		v.Add(new DerInteger(Prime1));
		v.Add(new DerInteger(Prime2));
		v.Add(new DerInteger(Exponent1));
		v.Add(new DerInteger(Exponent2));
		v.Add(new DerInteger(Coefficient));
		if (otherPrimeInfos != null) {
			v.Add(otherPrimeInfos);
		}
		return new DerSequence(v);
	}
}
