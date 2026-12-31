namespace Org.BouncyCastle.Asn1.Sec;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>the elliptic curve private key object from SEC 1</summary>
public partial class ECPrivateKey : Asn1Encodable {
	public static ECPrivateKey GetInstance(object obj) {
		if (obj is ECPrivateKey) {
			return (ECPrivateKey)obj;
		}
		if (obj != null) {
			return new ECPrivateKey(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static ECPrivateKey GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new ECPrivateKey(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
	}

	public static ECPrivateKey GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new ECPrivateKey(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
	}

	private readonly Asn1Sequence seq;

	private ECPrivateKey(Asn1Sequence seq) {
		int count = seq.Count;
		if (count < 2 || count > 4) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		DerInteger.GetInstance(seq.GetObjectAt(0));
		Asn1OctetString.GetInstance(seq.GetObjectAt(1));
		// parameters [0] then publicKey [1], each optional, in that order
		int i = 2;
		if (i < count && Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(i), 0) != null) {
			i++;
		}
		if (i < count && Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(i), 1) != null) {
			i++;
		}
		if (i != count) {
			throw new System.ArgumentException("unexpected element at position " + i);
		}
		this.seq = seq;
	}

	/// <summary>Base constructor.</summary>
	/// <param name="orderBitLength">the bitLength of the order of the curve.</param>
	/// <param name="key">the private key value.</param>
	public ECPrivateKey(int orderBitLength, BigInteger key) {
		byte[] bytes = BigIntegers.AsUnsignedByteArray((orderBitLength + 7) / 8, key);
		seq = new DerSequence(DerInteger.One, new DerOctetString(bytes));
	}

	public ECPrivateKey(int orderBitLength, BigInteger key, Asn1Encodable parameters) : this(orderBitLength, key, null, parameters) {
	}

	public ECPrivateKey(int orderBitLength, BigInteger key, DerBitString publicKey, Asn1Encodable parameters) {
		byte[] bytes = BigIntegers.AsUnsignedByteArray((orderBitLength + 7) / 8, key);
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(DerInteger.One);
		v.Add(new DerOctetString(bytes));
		if (parameters != null) {
			v.Add(new DerTaggedObject(true, 0, parameters));
		}
		if (publicKey != null) {
			v.Add(new DerTaggedObject(true, 1, publicKey));
		}
		seq = new DerSequence(v);
	}

	public ECPrivateKey(Asn1OctetString privateKey, Asn1Encodable parameters, DerBitString publicKey) {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(DerInteger.One);
		v.Add(privateKey);
		if (parameters != null) {
			v.Add(new DerTaggedObject(true, 0, parameters));
		}
		if (publicKey != null) {
			v.Add(new DerTaggedObject(true, 1, publicKey));
		}
		seq = new DerSequence(v);
	}

	public virtual BigInteger Key {
		get {
			return new BigInteger(1, PrivateKey.Octets);
		}
	}

	public virtual Asn1OctetString PrivateKey {
		get {
			return (Asn1OctetString)seq.GetObjectAt(1);
		}
	}

	public virtual DerBitString PublicKey {
		get {
			return (DerBitString)GetObjectInTag(1, IBerTags.BitString);
		}
	}

	public virtual Asn1Encodable ParametersObject {
		get {
			return GetObjectInTag(0, -1);
		}
	}

	private Asn1Encodable GetObjectInTag(int tagNo, int baseTagNo) {
		for (int i = 0, count = seq.Count; i < count; ++i) {
			Asn1Encodable element = seq.GetObjectAt(i);
			Asn1TaggedObject taggedObject = Asn1TaggedObject.GetContextOptional(element, tagNo);
			if (taggedObject != null) {
				return baseTagNo < 0 ? taggedObject.ExplicitBaseObject.ToAsn1Object() : taggedObject.GetBaseUniversal(true, baseTagNo);
			}
		}
		return null;
	}

	/// <summary>
	/// ECPrivateKey ::= SEQUENCE {
	///     version INTEGER { ecPrivkeyVer1(1) } (ecPrivkeyVer1),
	///     privateKey OCTET STRING,
	///     parameters [0] Parameters OPTIONAL,
	///     publicKey [1] BIT STRING OPTIONAL }
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		return seq;
	}
}
