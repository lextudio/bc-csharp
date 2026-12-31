namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

public partial class UnsignedInteger : Asn1Encodable {
	private int tagNo;

	private BigInteger value;

	public UnsignedInteger(int tagNo, BigInteger value) {
		this.tagNo = tagNo;
		this.value = value;
	}

	private UnsignedInteger(Asn1TaggedObject obj) {
		this.tagNo = obj.TagNo;
		this.value = new BigInteger(1, Asn1OctetString.GetInstance(obj, false).Octets);
	}

	public static UnsignedInteger GetInstance(object obj) {
		if (obj is UnsignedInteger) {
			return (UnsignedInteger)obj;
		}
		if (obj != null) {
			return new UnsignedInteger(Asn1TaggedObject.GetInstance(obj));
		}
		return null;
	}

	private byte[] ConvertValue() {
		byte[] v = value.ToByteArray();
		if (v[0] == 0) {
			byte[] tmp = new byte[v.Length - 1];
			JavaSystem.Arraycopy(v, 1, tmp, 0, tmp.Length);
			return tmp;
		}
		return v;
	}

	public virtual int TagNo {
		get {
			return tagNo;
		}
	}

	public virtual BigInteger Value {
		get {
			return value;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerTaggedObject(false, tagNo, new DerOctetString(ConvertValue()));
	}
}
