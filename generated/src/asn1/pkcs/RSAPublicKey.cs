namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class RsaPublicKey : Asn1Encodable {
	private BigInteger modulus;

	private BigInteger publicExponent;

	public static RsaPublicKey GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static RsaPublicKey GetInstance(object obj) {
		if (obj is RsaPublicKey) {
			return (RsaPublicKey)obj;
		}
		if (obj != null) {
			return new RsaPublicKey(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public RsaPublicKey(BigInteger modulus, BigInteger publicExponent) {
		this.modulus = modulus;
		this.publicExponent = publicExponent;
	}

	private RsaPublicKey(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.Objects;
		modulus = DerInteger.GetInstance(e.NextElement()).PositiveValue;
		publicExponent = DerInteger.GetInstance(e.NextElement()).PositiveValue;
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

	/// <summary>This outputs the key in PKCS1v2 format.</summary>
	/// <remarks>
	/// <code>
	///      RSAPublicKey ::= SEQUENCE {
	///                          modulus INTEGER, -- n
	///                          publicExponent INTEGER, -- e
	///                      }
	/// </code>
	/// <para></para>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(new DerInteger(Modulus), new DerInteger(PublicExponent));
	}
}
