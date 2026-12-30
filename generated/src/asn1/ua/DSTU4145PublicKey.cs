namespace Org.BouncyCastle.Asn1.UA;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

public partial class Dstu4145PublicKey : Asn1Encodable {
	private Asn1OctetString pubKey;

	public Dstu4145PublicKey(ECPoint pubKey) {
		// We always use big-endian in parameter encoding
		this.pubKey = new DerOctetString(Dstu4145PointEncoder.EncodePoint(pubKey));
	}

	private Dstu4145PublicKey(Asn1OctetString ocStr) {
		pubKey = ocStr;
	}

	public static Dstu4145PublicKey GetInstance(object obj) {
		if (obj is Dstu4145PublicKey) {
			return (Dstu4145PublicKey)obj;
		}
		if (obj != null) {
			return new Dstu4145PublicKey(Asn1OctetString.GetInstance(obj));
		}
		return null;
	}

	public override Asn1Object ToAsn1Object() {
		return pubKey;
	}
}
