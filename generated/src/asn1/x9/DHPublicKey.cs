namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

/// <summary>X9.42 definition of a DHPublicKey</summary>
/// <remarks>
/// <code>
///     DHPublicKey ::= INTEGER
/// </code>
/// </remarks>
public partial class DHPublicKey : Asn1Encodable {
	private DerInteger y;

	/// <summary>Return a DHPublicKey from the passed in tagged object.</summary>
	/// <param name="obj">a tagged object.</param>
	/// <param name="explicit">true if the contents of the object is explictly tagged, false otherwise.</param>
	/// <returns>a DHPublicKey</returns>
	public static DHPublicKey GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(DerInteger.GetInstance(obj, @explicit));
	}

	/// <summary>Return a DHPublicKey from the passed in object.</summary>
	/// <param name="obj">an object for conversion or a byte[].</param>
	/// <returns>a DHPublicKey</returns>
	public static DHPublicKey GetInstance(object obj) {
		if (obj == null || obj is DHPublicKey) {
			return (DHPublicKey)obj;
		}
		if (obj is DerInteger) {
			return new DHPublicKey((DerInteger)obj);
		}
		throw new System.ArgumentException("Invalid DHPublicKey: " + obj.GetType().GetName());
	}

	private DHPublicKey(DerInteger y) {
		if (y == null) {
			throw new System.ArgumentException("'y' cannot be null");
		}
		this.y = y;
	}

	/// <summary>Base constructor.</summary>
	/// <param name="y">the public value Y.</param>
	public DHPublicKey(BigInteger y) {
		if (y == null) {
			throw new System.ArgumentException("'y' cannot be null");
		}
		this.y = new DerInteger(y);
	}

	/// <summary>Return the public value Y for the key.</summary>
	/// <returns>the Y value.</returns>
	public virtual global::Org.BouncyCastle.Asn1.DerInteger Y {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(this.y.PositiveValue);
		}
	}

	/// <summary>Return an ASN.1 primitive representation of this object.</summary>
	/// <returns>an ASN1Integer.</returns>
	public override Asn1Object ToAsn1Object() {
		return this.y;
	}
}
