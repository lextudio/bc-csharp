namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class RC2CbcParameter : Asn1Encodable {
	internal DerInteger version;

	internal Asn1OctetString iv;

	public static RC2CbcParameter GetInstance(object o) {
		if (o is RC2CbcParameter) {
			return (RC2CbcParameter)o;
		}
		if (o != null) {
			return new RC2CbcParameter(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public RC2CbcParameter(byte[] iv) {
		this.version = null;
		this.iv = new DerOctetString(iv);
	}

	public RC2CbcParameter(int parameterVersion, byte[] iv) {
		this.version = DerInteger.ValueOf(parameterVersion);
		this.iv = new DerOctetString(iv);
	}

	private RC2CbcParameter(Asn1Sequence seq) {
		if (seq.Count == 1) {
			version = null;
			iv = Asn1OctetString.GetInstance(seq.GetObjectAt(0));
		}
		else if (seq.Count == 2) {
			version = DerInteger.GetInstance(seq.GetObjectAt(0));
			iv = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
		}
		else {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
	}

	public virtual BigInteger RC2ParameterVersion {
		get {
			if (version == null) {
				return null;
			}
			return version.Value;
		}
	}

	public virtual DerInteger RC2ParameterVersionData {
		get {
			return version;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString IV {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(iv.GetOctets());
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (version != null) {
			v.Add(version);
		}
		v.Add(iv);
		return new DerSequence(v);
	}
}
