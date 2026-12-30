namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

/*
 * X9.42 definition of a DHPublicKey
 * <pre>
 *     DHPublicKey ::= INTEGER
 * </pre>
 */
public partial class DHPublicKey : Asn1Encodable {
	private DerInteger y;

	/*
	 * Return a DHPublicKey from the passed in tagged object.
	 *
	 * @param obj a tagged object.
	 * @param explicit true if the contents of the object is explictly tagged, false otherwise.
	 * @return a DHPublicKey
	 */
	public static DHPublicKey GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(DerInteger.GetInstance(obj, @explicit));
	}

	/*
	 * Return a DHPublicKey from the passed in object.
	 *
	 * @param obj an object for conversion or a byte[].
	 * @return a DHPublicKey
	 */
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

	/*
	 * Base constructor.
	 *
	 * @param y the public value Y.
	 */
	public DHPublicKey(BigInteger y) {
		if (y == null) {
			throw new System.ArgumentException("'y' cannot be null");
		}
		this.y = new DerInteger(y);
	}

	/*
	 * Return the public value Y for the key.
	 *
	 * @return the Y value.
	 */
	public virtual global::Org.BouncyCastle.Asn1.DerInteger Y {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(this.y.PositiveValue);
		}
	}

	/*
	 * Return an ASN.1 primitive representation of this object.
	 *
	 * @return an ASN1Integer.
	 */
	public override Asn1Object ToAsn1Object() {
		return this.y;
	}
}
